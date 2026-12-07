//! Reads a domain's `_browserid` TXT records straight from its
//! authoritative servers, over TCP (protocol v2 §3.4, rule 1).
//!
//! The lookup starts at the root servers and follows referrals itself: no
//! recursive resolver's answer is taken on trust. Once it reaches the zone
//! that holds the name, it asks every server of that zone and requires
//! their answers to agree.
//!
//! Along the way it notes whether each delegation carried a DS record. If
//! all did, the domain is DNSSEC-signed, and the caller must also validate
//! a chain.

use std::collections::BTreeSet;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use serde::{Deserialize, Serialize};

/// IPv4 addresses of the root servers, a to m.
pub const ROOT_SERVERS: [Ipv4Addr; 13] = [
	Ipv4Addr::new(198, 41, 0, 4), Ipv4Addr::new(170, 247, 170, 2), Ipv4Addr::new(192, 33, 4, 12),
	Ipv4Addr::new(199, 7, 91, 13), Ipv4Addr::new(192, 203, 230, 10), Ipv4Addr::new(192, 5, 5, 241),
	Ipv4Addr::new(192, 112, 36, 4), Ipv4Addr::new(198, 97, 190, 53), Ipv4Addr::new(192, 36, 148, 17),
	Ipv4Addr::new(192, 58, 128, 30), Ipv4Addr::new(193, 0, 14, 129), Ipv4Addr::new(199, 7, 83, 42),
	Ipv4Addr::new(202, 12, 27, 33),
];

/// The most queries one lookup may send, everything included.
const MAX_QUERIES: usize = 60;
/// How deep the search for a name server's own address may nest.
const MAX_DEPTH: usize = 3;
/// How many servers of a zone are tried before giving up on a referral step.
const TRIES_PER_STEP: usize = 3;
/// How many servers of the final zone are asked for the record.
const MAX_FINAL_SERVERS: usize = 8;
const QUERY_TIMEOUT: Duration = Duration::from_secs(4);
const TYPE_DS: u16 = 43;

/// Sends one query to one server.
pub trait Exchange: Send + Sync {
	fn ask<'a>(&'a self, server: IpAddr, query: &'a Message) -> Pin<Box<dyn Future<Output = Result<Message, String>> + Send + 'a>>;
}

/// DNS over TCP, port 53.
pub struct Tcp;

impl Exchange for Tcp {
	fn ask<'a>(&'a self, server: IpAddr, query: &'a Message) -> Pin<Box<dyn Future<Output = Result<Message, String>> + Send + 'a>> {
		Box::pin(async move {
			use tokio::io::{AsyncReadExt, AsyncWriteExt};
			let run = async {
				let bytes = query.to_vec().map_err(|e| e.to_string())?;
				let mut s = tokio::net::TcpStream::connect((server, 53)).await.map_err(|e| e.to_string())?;
				let mut framed = (bytes.len() as u16).to_be_bytes().to_vec();
				framed.extend(bytes);
				s.write_all(&framed).await.map_err(|e| e.to_string())?;
				let mut len = [0u8; 2];
				s.read_exact(&mut len).await.map_err(|e| e.to_string())?;
				let mut resp = vec![0u8; u16::from_be_bytes(len) as usize];
				s.read_exact(&mut resp).await.map_err(|e| e.to_string())?;
				let msg = Message::from_vec(&resp).map_err(|e| e.to_string())?;
				if msg.id() != query.id() { return Err("answer to another query".to_string()); }
				Ok(msg)
			};
			tokio::time::timeout(QUERY_TIMEOUT, run).await.map_err(|_| "timed out".to_string())?
		})
	}
}

/// What one network location saw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sighting {
	/// Every TXT record at the name, sorted. Empty: the name has none.
	pub records: Vec<String>,
	/// Every delegation from the root to the zone carried a DS record.
	pub signed: bool,
	/// The zone that answered for the name.
	pub zone: String,
	/// The servers of that zone that answered, as `address` strings.
	pub servers: Vec<String>,
}

fn query(name: &Name, ty: RecordType, id: u16) -> Message {
	let mut m = Message::new();
	m.set_id(id).set_message_type(MessageType::Query).set_op_code(OpCode::Query).set_recursion_desired(false);
	m.add_query(Query::query(name.clone(), ty));
	// DO: a parent then includes the DS records with a referral.
	let mut edns = Edns::new();
	edns.set_dnssec_ok(true).set_max_payload(1232);
	m.set_edns(edns);
	m
}

struct Walk<'a> {
	net: &'a dyn Exchange,
	roots: &'a [IpAddr],
	sent: AtomicUsize,
}

/// Where a walk ended: the servers of the zone that holds the name.
struct Found {
	zone: Name,
	servers: Vec<IpAddr>,
	signed: bool,
}

impl Walk<'_> {
	async fn ask(&self, server: IpAddr, name: &Name, ty: RecordType) -> Result<Message, String> {
		let n = self.sent.fetch_add(1, Ordering::Relaxed);
		if n >= MAX_QUERIES { return Err("too many queries".into()); }
		let q = query(name, ty, (n as u16).wrapping_mul(40503).wrapping_add(0x5a17));
		self.net.ask(server, &q).await
	}

	/// Follows referrals from the root to the zone holding `name`.
	fn descend<'b>(&'b self, name: &'b Name, ty: RecordType, depth: usize) -> Pin<Box<dyn Future<Output = Result<(Found, Message), String>> + Send + 'b>> {
		Box::pin(async move {
			let mut zone = Name::root();
			let mut servers: Vec<IpAddr> = self.roots.to_vec();
			let mut signed = true;
			loop {
				let mut last_err = "no servers".to_string();
				let mut resp = None;
				for s in servers.iter().take(TRIES_PER_STEP) {
					match self.ask(*s, name, ty).await {
						Ok(m) => { resp = Some(m); break; },
						Err(e) => last_err = format!("{s}: {e}"),
					}
				}
				let Some(resp) = resp else { return Err(format!("zone {zone}: {last_err}")) };
				match resp.response_code() {
					ResponseCode::NoError | ResponseCode::NXDomain => {},
					rc => return Err(format!("zone {zone}: {rc}")),
				}
				if resp.authoritative() { return Ok((Found { zone, servers, signed }, resp)); }

				// A referral: NS records for a zone below this one that holds the name.
				let ns: Vec<(&Name, &Name)> = resp
					.name_servers()
					.iter()
					.filter_map(|r| match r.data() { RData::NS(ns) => Some((r.name(), &ns.0)), _ => None })
					.collect();
				let Some(child) = ns.first().map(|(owner, _)| (*owner).to_lowercase()) else {
					return Err(format!("zone {zone}: neither an answer nor a referral"));
				};
				if !child.zone_of(name) || !zone.zone_of(&child) || child.num_labels() <= zone.num_labels() {
					return Err(format!("zone {zone}: a referral to {child}, which is not below it"));
				}
				let has_ds = resp.name_servers().iter().any(|r| u16::from(r.record_type()) == TYPE_DS && r.name().to_lowercase() == child);
				signed = signed && has_ds;

				let names: BTreeSet<Name> = ns.iter().filter(|(o, _)| o.to_lowercase() == child).map(|(_, n)| n.to_lowercase()).collect();
				let mut next: Vec<IpAddr> = Vec::new();
				for r in resp.additionals() {
					if let RData::A(a) = r.data() {
						if names.contains(&r.name().to_lowercase()) { next.push(IpAddr::V4(a.0)); }
					}
				}
				if next.is_empty() {
					// No glue: the servers live in another zone. Find one's address.
					if depth >= MAX_DEPTH { return Err(format!("zone {child}: name servers nested too deep")); }
					for n in names.iter().take(TRIES_PER_STEP) {
						if let Ok(addrs) = self.addresses(n, depth + 1).await {
							next.extend(addrs);
							if next.len() >= 2 { break; }
						}
					}
				}
				if next.is_empty() { return Err(format!("zone {child}: no name server address found")); }
				next.sort();
				next.dedup();
				zone = child;
				servers = next;
			}
		})
	}

	async fn addresses(&self, host: &Name, depth: usize) -> Result<Vec<IpAddr>, String> {
		let (_, resp) = self.descend(host, RecordType::A, depth).await?;
		let addrs: Vec<IpAddr> = resp
			.answers()
			.iter()
			.filter(|r| r.name().to_lowercase() == *host)
			.filter_map(|r| match r.data() { RData::A(a) => Some(IpAddr::V4(a.0)), _ => None })
			.collect();
		if addrs.is_empty() { Err(format!("{host}: no address")) } else { Ok(addrs) }
	}
}

/// The TXT records at `name` in an authoritative answer, each record's
/// strings joined, sorted. An error for anything that is not a plain answer.
fn txt_of(resp: &Message, name: &Name) -> Result<Vec<String>, String> {
	if !resp.authoritative() { return Err("not authoritative".into()); }
	match resp.response_code() {
		ResponseCode::NoError | ResponseCode::NXDomain => {},
		rc => return Err(rc.to_string()),
	}
	let mut out = Vec::new();
	for r in resp.answers() {
		if r.name().to_lowercase() != *name { continue; }
		match r.data() {
			RData::TXT(t) => {
				let bytes: Vec<u8> = t.txt_data().iter().flat_map(|s| s.iter().copied()).collect();
				out.push(String::from_utf8(bytes).map_err(|_| "a TXT record that is not UTF-8".to_string())?);
			},
			RData::CNAME(_) => return Err("the name is an alias (CNAME), which is not followed".into()),
			_ => {},
		}
	}
	out.sort();
	Ok(out)
}

/// Looks up the TXT records at `_browserid.<domain>`.
pub async fn sight(net: &dyn Exchange, roots: &[IpAddr], domain: &str) -> Result<Sighting, String> {
	let name = Name::from_ascii(format!("_browserid.{domain}.")).map_err(|e| e.to_string())?.to_lowercase();
	let walk = Walk { net, roots, sent: AtomicUsize::new(0) };
	let (found, first) = walk.descend(&name, RecordType::TXT, 0).await?;
	let expected = txt_of(&first, &name)?;

	// Every server of the zone must say the same thing.
	let mut answered = Vec::new();
	let mut failed = Vec::new();
	for s in found.servers.iter().take(MAX_FINAL_SERVERS) {
		match walk.ask(*s, &name, RecordType::TXT).await.and_then(|m| txt_of(&m, &name)) {
			Ok(records) if records == expected => answered.push(s.to_string()),
			Ok(_) => return Err(format!("the servers of {} disagree ({s} differs)", found.zone)),
			Err(e) => failed.push(format!("{s}: {e}")),
		}
	}
	let asked = found.servers.len().min(MAX_FINAL_SERVERS);
	if answered.len() < asked.min(2) {
		return Err(format!("too few servers of {} answered ({})", found.zone, failed.join("; ")));
	}
	Ok(Sighting { records: expected, signed: found.signed, zone: found.zone.to_ascii(), servers: answered })
}

#[cfg(test)]
pub(crate) mod tests {
	use super::*;
	use hickory_proto::rr::rdata::{A, CNAME, NS, NULL, TXT};
	use hickory_proto::rr::Record;
	use std::collections::HashMap;
	use std::sync::Mutex;

	/// A pretend internet: zones, each served at some addresses.
	#[derive(Default)]
	pub(crate) struct Net {
		/// server address → the zone it serves
		servers: HashMap<IpAddr, String>,
		zones: HashMap<String, Zone>,
		/// Servers that do not answer.
		pub down: Mutex<Vec<IpAddr>>,
		/// Per-server replacement TXT answers, to model a server that lies.
		pub lies: Mutex<HashMap<IpAddr, Vec<String>>>,
	}

	#[derive(Default)]
	struct Zone {
		/// child zone → (name server names, glue, has DS)
		delegations: HashMap<String, (Vec<String>, Vec<(String, Ipv4Addr)>, bool)>,
		txt: HashMap<String, Vec<String>>,
		a: HashMap<String, Vec<Ipv4Addr>>,
		cname: HashMap<String, String>,
	}

	pub(crate) fn ip(n: u8) -> IpAddr { IpAddr::V4(Ipv4Addr::new(10, 0, 0, n)) }
	fn n(s: &str) -> Name { Name::from_ascii(s).unwrap() }

	impl Net {
		pub(crate) fn zone(&mut self, name: &str, at: &[u8]) -> &mut Self {
			for a in at { self.servers.insert(ip(*a), name.to_string()); }
			self.zones.entry(name.to_string()).or_default();
			self
		}
		pub(crate) fn delegate(&mut self, parent: &str, child: &str, ns: &[(&str, Option<u8>)], ds: bool) -> &mut Self {
			let names = ns.iter().map(|(h, _)| h.to_string()).collect();
			let glue = ns.iter().filter_map(|(h, a)| a.map(|a| (h.to_string(), Ipv4Addr::new(10, 0, 0, a)))).collect();
			self.zones.get_mut(parent).unwrap().delegations.insert(child.to_string(), (names, glue, ds));
			self
		}
		pub(crate) fn txt(&mut self, zone: &str, name: &str, records: &[&str]) -> &mut Self {
			self.zones.get_mut(zone).unwrap().txt.insert(name.to_string(), records.iter().map(|s| s.to_string()).collect());
			self
		}
		pub(crate) fn a(&mut self, zone: &str, name: &str, at: u8) -> &mut Self {
			self.zones.get_mut(zone).unwrap().a.entry(name.to_string()).or_default().push(Ipv4Addr::new(10, 0, 0, at));
			self
		}
		pub(crate) fn cname(&mut self, zone: &str, name: &str, to: &str) -> &mut Self {
			self.zones.get_mut(zone).unwrap().cname.insert(name.to_string(), to.to_string());
			self
		}

		/// The root at 10.0.0.1, `com.` at .2 (signed), and `example.com.`
		/// at .3 and .4, delegated with glue.
		pub(crate) fn simple(signed: bool) -> Net {
			let mut net = Net::default();
			net.zone(".", &[1]).zone("com.", &[2]).zone("example.com.", &[3, 4]);
			net.delegate(".", "com.", &[("a.gtld.net.", Some(2))], true);
			net.delegate("com.", "example.com.", &[("ns1.example.com.", Some(3)), ("ns2.example.com.", Some(4))], signed);
			net
		}
	}

	impl Exchange for Net {
		fn ask<'a>(&'a self, server: IpAddr, query: &'a Message) -> Pin<Box<dyn Future<Output = Result<Message, String>> + Send + 'a>> {
			Box::pin(async move {
				if self.down.lock().unwrap().contains(&server) { return Err("connection refused".into()); }
				let zone_name = self.servers.get(&server).ok_or("no such server")?;
				let zone = &self.zones[zone_name];
				let q = query.queries()[0].clone();
				assert!(!query.recursion_desired(), "the lookup must not ask for recursion");
				assert!(query.extensions().as_ref().is_some_and(|e| e.flags().dnssec_ok), "the lookup must set DO");
				let qname = q.name().to_lowercase().to_ascii();
				let mut m = Message::new();
				m.set_id(query.id()).set_message_type(MessageType::Response).add_query(q.clone());
				// The deepest delegation that covers the name.
				let referral = zone.delegations.iter().filter(|(child, _)| n(child).zone_of(&n(&qname))).max_by_key(|(c, _)| c.len());
				if let Some((child, (names, glue, ds))) = referral {
					for h in names { m.add_name_server(Record::from_rdata(n(child), 300, RData::NS(NS(n(h))))); }
					if *ds { m.add_name_server(Record::from_rdata(n(child), 300, RData::Unknown { code: RecordType::DS, rdata: NULL::with(vec![1, 2, 3]) })); }
					for (h, a) in glue { m.add_additional(Record::from_rdata(n(h), 300, RData::A(A(*a)))); }
					return Ok(m);
				}
				m.set_authoritative(true);
				if let Some(to) = zone.cname.get(&qname) {
					m.add_answer(Record::from_rdata(n(&qname), 300, RData::CNAME(CNAME(n(to)))));
					return Ok(m);
				}
				match q.query_type() {
					RecordType::TXT => {
						let lie = self.lies.lock().unwrap().get(&server).cloned();
						for t in lie.as_ref().or(zone.txt.get(&qname)).into_iter().flatten() {
							m.add_answer(Record::from_rdata(n(&qname), 300, RData::TXT(TXT::new(vec![t.clone()]))));
						}
					},
					RecordType::A => {
						for a in zone.a.get(&qname).into_iter().flatten() { m.add_answer(Record::from_rdata(n(&qname), 300, RData::A(A(*a)))); }
					},
					_ => {},
				}
				Ok(m)
			})
		}
	}

	const REC: &str = "v=browserid2; key=sha256:UGXzZAaZixx-5UdVLgh5xMT8hR-p7FOXYESTi-4k6UQ";

	async fn look(net: &Net, domain: &str) -> Result<Sighting, String> { sight(net, &[ip(1)], domain).await }

	#[tokio::test]
	async fn finds_the_record_at_every_server_of_the_zone() {
		let mut net = Net::simple(true);
		net.txt("example.com.", "_browserid.example.com.", &[REC, "v=other"]);
		let s = look(&net, "Example.COM").await.unwrap();
		assert_eq!(s.records, vec![REC.to_string(), "v=other".to_string()]);
		assert_eq!((s.signed, s.zone.as_str()), (true, "example.com."));
		assert_eq!(s.servers, vec!["10.0.0.3", "10.0.0.4"]);
	}

	#[tokio::test]
	async fn a_name_with_no_record_is_an_empty_sighting_not_an_error() {
		let net = Net::simple(false);
		let s = look(&net, "example.com").await.unwrap();
		assert!(s.records.is_empty() && !s.signed);
	}

	#[tokio::test]
	async fn one_unsigned_delegation_makes_the_domain_unsigned() {
		let mut net = Net::simple(false);
		net.txt("example.com.", "_browserid.example.com.", &[REC]);
		assert!(!look(&net, "example.com").await.unwrap().signed);
		// A signed child under an unsigned parent is still unsigned.
		let mut net = Net::default();
		net.zone(".", &[1]).zone("com.", &[2]).zone("example.com.", &[3, 4]);
		net.delegate(".", "com.", &[("a.gtld.net.", Some(2))], false);
		net.delegate("com.", "example.com.", &[("ns1.example.com.", Some(3)), ("ns2.example.com.", Some(4))], true);
		assert!(!look(&net, "example.com").await.unwrap().signed);
	}

	#[tokio::test]
	async fn servers_that_disagree_are_an_error() {
		let mut net = Net::simple(false);
		net.txt("example.com.", "_browserid.example.com.", &[REC]);
		net.lies.lock().unwrap().insert(ip(4), vec!["v=browserid2; key=sha256:AAAA".into()]);
		assert!(look(&net, "example.com").await.unwrap_err().contains("disagree"));
		// A server that hides the record also disagrees.
		net.lies.lock().unwrap().insert(ip(4), vec![]);
		assert!(look(&net, "example.com").await.unwrap_err().contains("disagree"));
	}

	#[tokio::test]
	async fn one_answering_server_of_two_is_not_enough() {
		let mut net = Net::simple(false);
		net.txt("example.com.", "_browserid.example.com.", &[REC]);
		net.down.lock().unwrap().push(ip(4));
		assert!(look(&net, "example.com").await.unwrap_err().contains("too few"));
	}

	#[tokio::test]
	async fn name_servers_in_another_zone_are_found_by_a_second_walk() {
		let mut net = Net::default();
		net.zone(".", &[1]).zone("com.", &[2]).zone("net.", &[5]).zone("dns.net.", &[6]).zone("example.com.", &[7, 8]);
		net.delegate(".", "com.", &[("a.gtld.net.", Some(2))], true);
		net.delegate(".", "net.", &[("b.gtld.net.", Some(5))], true);
		net.delegate("net.", "dns.net.", &[("ns.dns.net.", Some(6))], true);
		net.delegate("com.", "example.com.", &[("x.dns.net.", None), ("y.dns.net.", None)], true);
		net.a("dns.net.", "x.dns.net.", 7).a("dns.net.", "y.dns.net.", 8);
		net.txt("example.com.", "_browserid.example.com.", &[REC]);
		let s = look(&net, "example.com").await.unwrap();
		assert_eq!((s.records, s.servers), (vec![REC.to_string()], vec!["10.0.0.7".to_string(), "10.0.0.8".to_string()]));
	}

	#[tokio::test]
	async fn the_record_name_may_be_its_own_zone() {
		let mut net = Net::simple(true);
		net.zone("_browserid.example.com.", &[9, 10]);
		net.delegate("example.com.", "_browserid.example.com.", &[("ns1.host.example.com.", Some(9)), ("ns2.host.example.com.", Some(10))], false);
		net.txt("_browserid.example.com.", "_browserid.example.com.", &[REC]);
		let s = look(&net, "example.com").await.unwrap();
		assert_eq!((s.zone.as_str(), s.signed), ("_browserid.example.com.", false));
	}

	#[tokio::test]
	async fn refusals() {
		// An alias is not followed.
		let mut net = Net::simple(false);
		net.cname("example.com.", "_browserid.example.com.", "elsewhere.example.net.");
		assert!(look(&net, "example.com").await.unwrap_err().contains("alias"));
		// A referral sideways or upwards is not followed.
		let mut net = Net::default();
		net.zone(".", &[1]).zone("com.", &[2]);
		net.delegate(".", "com.", &[("a.gtld.net.", Some(2))], true);
		net.zones.get_mut("com.").unwrap().delegations.insert("com.".into(), (vec!["a.gtld.net.".into()], vec![("a.gtld.net.".into(), Ipv4Addr::new(10, 0, 0, 2))], true));
		assert!(look(&net, "example.com").await.unwrap_err().contains("not below"));
		// A dead zone.
		let net = Net::simple(false);
		net.down.lock().unwrap().extend([ip(3), ip(4)]);
		assert!(look(&net, "example.com").await.is_err());
		// Name servers that need each other to be found do not loop forever.
		let mut net = Net::default();
		net.zone(".", &[1]).zone("com.", &[2]);
		net.delegate(".", "com.", &[("a.gtld.net.", Some(2))], true);
		net.delegate("com.", "example.com.", &[("ns.other.com.", None)], true);
		net.delegate("com.", "other.com.", &[("ns.example.com.", None)], true);
		assert!(look(&net, "example.com").await.is_err());
	}
}
