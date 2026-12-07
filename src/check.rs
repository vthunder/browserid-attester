//! One check of one domain (protocol v2 §3.4, rules 1 and 2): what every
//! network location sees at the authoritative servers, whether they agree,
//! the DNSSEC chain if the domain is signed, and the issuer's support
//! document.
//!
//! A check ends in one of three ways. The domain has a record
//! ([`Seen::Record`]), it has none ([`Seen::Absent`]), or the check could
//! not tell ([`Outcome::Unknown`]). Only the first two change what the
//! attester signs. An attacker who can make checks fail can stop a change
//! from being noticed, but cannot cause one.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};

use crate::lookup::{sight, Exchange, Sighting};
use crate::policy::Seen;
use crate::record::{is_v2_record, IssuerKey, Record};

type Fut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A place the record is read from.
pub trait Location: Send + Sync {
	fn name(&self) -> &str;
	fn sight<'a>(&'a self, domain: &'a str) -> Fut<'a, Result<Sighting, String>>;
}

/// This process: an iterative lookup from the root servers.
pub struct Here {
	pub name: String,
	pub net: Box<dyn Exchange>,
	pub roots: Vec<IpAddr>,
}

impl Location for Here {
	fn name(&self) -> &str { &self.name }
	fn sight<'a>(&'a self, domain: &'a str) -> Fut<'a, Result<Sighting, String>> {
		Box::pin(sight(&*self.net, &self.roots, domain))
	}
}

/// Another host running this program in probe mode, asked over HTTPS.
pub struct Probe {
	pub name: String,
	/// The probe's base URL.
	pub url: String,
	pub token: String,
	pub http: reqwest::Client,
}

impl Location for Probe {
	fn name(&self) -> &str { &self.name }
	fn sight<'a>(&'a self, domain: &'a str) -> Fut<'a, Result<Sighting, String>> {
		Box::pin(async move {
			let url = format!("{}/probe", self.url.trim_end_matches('/'));
			let resp = self.http.get(url).query(&[("domain", domain)]).bearer_auth(&self.token).send().await.map_err(|e| e.to_string())?;
			if !resp.status().is_success() {
				let status = resp.status();
				let body = resp.text().await.unwrap_or_default();
				return Err(format!("{status}: {}", body.chars().take(200).collect::<String>()));
			}
			resp.json::<Sighting>().await.map_err(|e| e.to_string())
		})
	}
}

/// Validates the real DNSSEC chain for a name.
pub trait Chain: Send + Sync {
	/// The TXT records the chain proves at `name` (none: a proven absence),
	/// or why there is no valid chain.
	fn txt<'a>(&'a self, name: &'a str) -> Fut<'a, Result<Vec<String>, String>>;
}

/// Builds the chain through a recursive resolver, over TCP, and validates
/// it against the IANA root. The resolver is not trusted: every record it
/// returns is checked.
pub struct ResolverChain(pub SocketAddr);

impl Chain for ResolverChain {
	fn txt<'a>(&'a self, name: &'a str) -> Fut<'a, Result<Vec<String>, String>> {
		Box::pin(async move {
			use dnssec_prover::rr::{Name, RR};
			const TYPE_TXT: u16 = 16;
			let name = Name::try_from(name).map_err(|_| "not a name the prover can represent".to_string())?;
			let build = dnssec_prover::query::build_txt_proof_async(self.0, &name);
			let (proof, _) = tokio::time::timeout(Duration::from_secs(20), build)
				.await
				.map_err(|_| "building the chain timed out".to_string())?
				.map_err(|e| format!("building the chain: {e}"))?;
			let rrs = dnssec_prover::ser::parse_rr_stream(&proof).map_err(|_| "unparseable chain".to_string())?;
			let v = dnssec_prover::validation::verify_rr_stream(&rrs).map_err(|e| format!("invalid chain: {e:?}"))?;
			let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
			if now < v.valid_from || now >= v.expires { return Err("chain is outside its validity window".into()); }
			let mut out = Vec::new();
			for rr in v.resolve_name(&name) {
				if let RR::Txt(t) = rr {
					out.push(String::from_utf8(t.data.as_vec()).map_err(|_| "a TXT record that is not UTF-8".to_string())?);
				}
			}
			if out.is_empty() && !v.nsec_proves_no_data(&name, TYPE_TXT) {
				return Err("the chain proves neither a record nor its absence".into());
			}
			out.sort();
			Ok(out)
		})
	}
}

/// The parts of an issuer's support document the attester reads.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SupportDocument {
	#[serde(default)]
	pub keys: Vec<String>,
	#[serde(default, rename = "key-statement")]
	pub key_statement: Option<String>,
	#[serde(default)]
	pub contact: Option<String>,
}

/// Fetches support documents.
pub trait Documents: Send + Sync {
	/// The document for `issuer`, served by `host`.
	fn fetch<'a>(&'a self, host: &'a str, issuer: &'a str) -> Fut<'a, Result<SupportDocument, String>>;
}

/// The largest support document read.
pub const MAX_DOCUMENT_BYTES: usize = 64 * 1024;

/// HTTPS, no redirects, and only to addresses on the public internet.
pub struct Https;

/// Whether an address is on the public internet: not loopback, private,
/// link-local, unique-local, unspecified, multicast, broadcast,
/// documentation or carrier-grade NAT.
pub fn is_public(ip: IpAddr) -> bool {
	match ip {
		IpAddr::V4(a) => {
			let o = a.octets();
			!(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_unspecified() || a.is_broadcast() || a.is_documentation()
				|| a.is_multicast() || (o[0] == 100 && o[1] & 0xc0 == 0x40) || o[0] == 0 || o[0] >= 240)
		},
		IpAddr::V6(a) => {
			if let Some(v4) = a.to_ipv4_mapped() { return is_public(IpAddr::V4(v4)); }
			let s = a.segments()[0];
			!(a.is_loopback() || a.is_unspecified() || a.is_multicast() || s & 0xfe00 == 0xfc00 || s & 0xffc0 == 0xfe80)
		},
	}
}

impl Documents for Https {
	fn fetch<'a>(&'a self, host: &'a str, issuer: &'a str) -> Fut<'a, Result<SupportDocument, String>> {
		Box::pin(async move {
			if !valid_domain(host) { return Err(format!("{host} is not a host name")); }
			let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, 443)).await.map_err(|e| format!("resolve {host}: {e}"))?.collect();
			if addrs.is_empty() || addrs.iter().any(|a| !is_public(a.ip())) {
				return Err(format!("{host} does not resolve to public addresses only"));
			}
			// The connection goes to the addresses just checked, not to
			// whatever the name resolves to a moment later.
			let client = reqwest::Client::builder()
				.redirect(reqwest::redirect::Policy::none())
				.resolve_to_addrs(host, &addrs)
				.connect_timeout(Duration::from_secs(5))
				.timeout(Duration::from_secs(10))
				.build()
				.map_err(|e| e.to_string())?;
			let mut req = client.get(format!("https://{host}/.well-known/browserid"));
			// A host serving many issuers is told which one is wanted.
			if host != issuer { req = req.query(&[("domain", issuer)]); }
			let mut resp = req.send().await.map_err(|e| e.to_string())?.error_for_status().map_err(|e| e.to_string())?;
			let mut body = Vec::new();
			while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
				if body.len() + chunk.len() > MAX_DOCUMENT_BYTES { return Err("support document is too large".into()); }
				body.extend_from_slice(&chunk);
			}
			serde_json::from_slice(&body).map_err(|e| format!("support document: {e}"))
		})
	}
}

/// Whether `d` is a domain the attester will look at: lowercase letters,
/// digits and hyphens in at least two labels, short enough to carry the
/// `_browserid.` label, and not an IP address.
pub fn valid_domain(d: &str) -> bool {
	let labels: Vec<&str> = d.split('.').collect();
	d.len() <= 240
		&& labels.len() >= 2
		&& labels.iter().all(|l| {
			!l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
		})
		&& !labels.last().is_some_and(|tld| tld.bytes().all(|c| c.is_ascii_digit()))
}

/// A contact worth remembering: one plausible email address.
fn valid_contact(c: &str) -> bool {
	c.len() <= 254 && c.split_once('@').is_some_and(|(l, d)| !l.is_empty() && valid_domain(&d.to_ascii_lowercase()) && !l.contains('@'))
		&& c.bytes().all(|b| b.is_ascii_graphic())
}

/// How a check ended.
#[derive(Debug, Clone)]
pub enum Outcome {
	Seen(Seen),
	/// The check could not tell; nothing changes.
	Unknown(String),
}

pub struct Checker {
	pub locations: Vec<Box<dyn Location>>,
	pub chain: Box<dyn Chain>,
	pub documents: Box<dyn Documents>,
}

impl Checker {
	/// Checks `domain`. The second value is the evidence for the log.
	pub async fn check(&self, domain: &str) -> (Outcome, Value) {
		let mut evidence = json!({ "locations": [] });
		let unknown = |why: String, evidence: Value| (Outcome::Unknown(why), evidence);

		// 1. Every location reads the record; all must succeed and agree.
		let sightings = futures_util::future::join_all(self.locations.iter().map(|l| l.sight(domain))).await;
		let mut seen: Vec<Sighting> = Vec::new();
		let mut failure = None;
		for (l, s) in self.locations.iter().zip(sightings) {
			match s {
				Ok(s) => {
					evidence["locations"].as_array_mut().unwrap().push(json!({ "name": l.name(), "zone": s.zone, "signed": s.signed, "servers": s.servers, "records": s.records }));
					seen.push(s);
				},
				Err(e) => {
					evidence["locations"].as_array_mut().unwrap().push(json!({ "name": l.name(), "error": e }));
					failure.get_or_insert(format!("location {}: {e}", l.name()));
				},
			}
		}
		if let Some(f) = failure { return unknown(f, evidence); }
		let Some(first) = seen.first() else { return unknown("no network locations are configured".into(), evidence) };
		if seen.iter().any(|s| s.records != first.records) { return unknown("the network locations disagree".into(), evidence); }
		let records = first.records.clone();
		// If any location saw a signed delegation, a chain is required.
		let signed = seen.iter().any(|s| s.signed);
		let v2: Vec<&String> = records.iter().filter(|r| is_v2_record(r)).collect();

		// 2. A signed domain must also prove what was seen.
		if signed {
			match self.chain.txt(&format!("_browserid.{domain}.")).await {
				Ok(proven) if proven == records => evidence["dnssec"] = json!("valid"),
				Ok(_) => {
					evidence["dnssec"] = json!("the chain proves different records");
					return unknown("DNSSEC-signed, and the chain proves different records".into(), evidence);
				},
				// The prover cannot validate every form of denial (NSEC3).
				// An absence that the servers agree on is taken on agreement.
				Err(e) if v2.is_empty() => evidence["dnssec"] = json!(format!("absence not proven: {e}")),
				Err(e) => {
					evidence["dnssec"] = json!(format!("refused: {e}"));
					return unknown(format!("DNSSEC-signed without a valid chain: {e}"), evidence);
				},
			}
		} else {
			evidence["dnssec"] = json!("unsigned");
		}

		// 3. Exactly one usable record, or none.
		let text = match v2.as_slice() {
			[] => return (Outcome::Seen(Seen::Absent), evidence),
			[one] => (*one).clone(),
			_ => return unknown("more than one v=browserid2 record".into(), evidence),
		};
		let Some(record) = Record::parse(&text) else { return unknown("the v=browserid2 record is not usable".into(), evidence) };

		// 4. The support document: keys for a later key statement, the
		// statement for this change, and where notices go. Optional.
		let host = record.host.clone().unwrap_or_else(|| domain.to_string()).to_ascii_lowercase();
		let (mut known_keys, mut contact, mut statement) = (Vec::new(), None, None);
		match self.documents.fetch(&host, domain).await {
			Ok(doc) => {
				known_keys = doc.keys.iter().filter_map(|k| IssuerKey::parse(k)).filter(|k| record.keys.contains(&k.hash())).collect();
				contact = doc.contact.filter(|c| valid_contact(c));
				statement = doc.key_statement;
				evidence["support_document"] = json!({ "host": host, "keys_matched": known_keys.len() });
			},
			Err(e) => evidence["support_document"] = json!({ "host": host, "error": e }),
		}
		(Outcome::Seen(Seen::Record { text, record, signed, known_keys, contact, statement }), evidence)
	}
}

#[cfg(test)]
pub(crate) mod tests {
	use super::*;
	use crate::lookup::tests::{ip, Net};
	use std::collections::HashMap;
	use std::sync::Mutex;

	pub(crate) const REC: &str = "v=browserid2; key=sha256:UGXzZAaZixx-5UdVLgh5xMT8hR-p7FOXYESTi-4k6UQ";

	/// A chain validator with scripted answers.
	#[derive(Default)]
	pub(crate) struct FakeChain(pub Mutex<HashMap<String, Result<Vec<String>, String>>>);
	impl Chain for FakeChain {
		fn txt<'a>(&'a self, name: &'a str) -> Fut<'a, Result<Vec<String>, String>> {
			Box::pin(async move { self.0.lock().unwrap().get(name).cloned().unwrap_or(Err("no chain".into())) })
		}
	}

	/// Support documents by host.
	#[derive(Default)]
	pub(crate) struct FakeDocs(pub Mutex<HashMap<String, SupportDocument>>);
	impl Documents for FakeDocs {
		fn fetch<'a>(&'a self, host: &'a str, _issuer: &'a str) -> Fut<'a, Result<SupportDocument, String>> {
			Box::pin(async move { self.0.lock().unwrap().get(host).cloned().ok_or("connection refused".to_string()) })
		}
	}

	struct Fixed(&'static str, Result<Sighting, String>);
	impl Location for Fixed {
		fn name(&self) -> &str { self.0 }
		fn sight<'a>(&'a self, _d: &'a str) -> Fut<'a, Result<Sighting, String>> { Box::pin(async move { self.1.clone() }) }
	}

	fn here(net: Net) -> Box<dyn Location> { Box::new(Here { name: "here".into(), net: Box::new(net), roots: vec![ip(1)] }) }
	fn sighting(records: &[&str], signed: bool) -> Result<Sighting, String> {
		Ok(Sighting { records: records.iter().map(|s| s.to_string()).collect(), signed, zone: "example.com.".into(), servers: vec!["10.0.0.3".into()] })
	}
	fn checker(locations: Vec<Box<dyn Location>>) -> Checker {
		Checker { locations, chain: Box::new(FakeChain::default()), documents: Box::new(FakeDocs::default()) }
	}
	fn with_chain(mut c: Checker, answer: Result<Vec<String>, String>) -> Checker {
		let chain = FakeChain::default();
		chain.0.lock().unwrap().insert("_browserid.example.com.".into(), answer);
		c.chain = Box::new(chain);
		c
	}
	fn is_record(o: &Outcome) -> bool { matches!(o, Outcome::Seen(Seen::Record { .. })) }
	fn is_absent(o: &Outcome) -> bool { matches!(o, Outcome::Seen(Seen::Absent)) }
	fn why(o: &Outcome) -> &str { if let Outcome::Unknown(w) = o { w } else { panic!("{o:?}") } }

	#[tokio::test]
	async fn an_unsigned_domain_is_taken_on_agreement() {
		let mut net = Net::simple(false);
		net.txt("example.com.", "_browserid.example.com.", &[REC, "v=spf1 -all"]);
		let (o, ev) = checker(vec![here(net)]).check("example.com").await;
		let Outcome::Seen(Seen::Record { text, signed, known_keys, .. }) = &o else { panic!("{o:?}") };
		assert_eq!((text.as_str(), *signed, known_keys.len()), (REC, false, 0));
		assert_eq!(ev["dnssec"], "unsigned");
		assert_eq!(ev["locations"][0]["servers"], json!(["10.0.0.3", "10.0.0.4"]));
		assert!(ev["support_document"]["error"].is_string());

		let (o, _) = checker(vec![here(Net::simple(false))]).check("example.com").await;
		assert!(is_absent(&o));
	}

	#[tokio::test]
	async fn every_location_must_answer_and_agree() {
		let ok = || -> Box<dyn Location> { Box::new(Fixed("a", sighting(&[REC], false))) };
		let (o, _) = checker(vec![ok(), Box::new(Fixed("b", sighting(&[REC], false)))]).check("example.com").await;
		assert!(is_record(&o));
		let (o, ev) = checker(vec![ok(), Box::new(Fixed("b", Err("timed out".into())))]).check("example.com").await;
		assert_eq!(why(&o), "location b: timed out");
		assert_eq!(ev["locations"][1]["error"], "timed out");
		let (o, _) = checker(vec![ok(), Box::new(Fixed("b", sighting(&[], false)))]).check("example.com").await;
		assert_eq!(why(&o), "the network locations disagree");
		let (o, _) = checker(vec![]).check("example.com").await;
		assert!(matches!(o, Outcome::Unknown(_)));
	}

	#[tokio::test]
	async fn a_signed_domain_needs_a_chain_that_proves_the_same_records() {
		let signed = || -> Vec<Box<dyn Location>> { vec![Box::new(Fixed("a", sighting(&[REC], true)))] };
		let (o, ev) = with_chain(checker(signed()), Ok(vec![REC.into()])).check("example.com").await;
		assert!(matches!(&o, Outcome::Seen(Seen::Record { signed: true, .. })));
		assert_eq!(ev["dnssec"], "valid");
		// A broken chain is a refusal, not an unsigned domain.
		let (o, _) = with_chain(checker(signed()), Err("invalid chain".into())).check("example.com").await;
		assert!(why(&o).starts_with("DNSSEC-signed without a valid chain"));
		// A chain for other records.
		let (o, _) = with_chain(checker(signed()), Ok(vec!["v=browserid2; key=sha256:other".into()])).check("example.com").await;
		assert!(why(&o).contains("different records"));
		// One location seeing a signed delegation is enough to require it.
		let mixed: Vec<Box<dyn Location>> = vec![Box::new(Fixed("a", sighting(&[REC], false))), Box::new(Fixed("b", sighting(&[REC], true)))];
		let (o, _) = checker(mixed).check("example.com").await;
		assert!(matches!(o, Outcome::Unknown(_)));
	}

	#[tokio::test]
	async fn absence_in_a_signed_domain() {
		let gone = || -> Vec<Box<dyn Location>> { vec![Box::new(Fixed("a", sighting(&[], true)))] };
		let (o, ev) = with_chain(checker(gone()), Ok(vec![])).check("example.com").await;
		assert!(is_absent(&o));
		assert_eq!(ev["dnssec"], "valid");
		// A denial the prover cannot validate falls back to agreement, and says so.
		let (o, ev) = with_chain(checker(gone()), Err("NSEC3".into())).check("example.com").await;
		assert!(is_absent(&o));
		assert_eq!(ev["dnssec"], "absence not proven: NSEC3");
		// But a chain that proves a record the servers hide is not an absence.
		let (o, _) = with_chain(checker(gone()), Ok(vec![REC.into()])).check("example.com").await;
		assert!(matches!(o, Outcome::Unknown(_)));
	}

	#[tokio::test]
	async fn a_record_that_cannot_be_used_is_not_an_absence() {
		for records in [vec![REC, "v=browserid2; key=sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"], vec!["v=browserid2; key=nonsense"]] {
			let (o, _) = checker(vec![Box::new(Fixed("a", sighting(&records, false)))]).check("example.com").await;
			assert!(matches!(o, Outcome::Unknown(_)), "{records:?}");
		}
		// Only records that claim v=browserid2 count.
		let (o, _) = checker(vec![Box::new(Fixed("a", sighting(&["v=browserid1; key=x", "hello"], false)))]).check("example.com").await;
		assert!(is_absent(&o));
	}

	#[tokio::test]
	async fn the_support_document_supplies_keys_contact_and_statement() {
		#[derive(Deserialize)]
		struct F { old_key: String, new_key: String, old_record: String }
		let f: F = serde_json::from_str(include_str!("../tests/fixtures/key-statement.json")).unwrap();
		let record = format!("{}; host=IdP.example.net", f.old_record);
		let mut c = checker(vec![Box::new(Fixed("a", Ok(Sighting { records: vec![record], signed: false, zone: "example.com.".into(), servers: vec![] })))]);
		let docs = FakeDocs::default();
		docs.0.lock().unwrap().insert("idp.example.net".into(), SupportDocument {
			// The record vouches for the old key only; junk is skipped.
			keys: vec![f.old_key.clone(), f.new_key.clone(), "mldsa44:junk".into()],
			key_statement: Some("a.b.c".into()),
			contact: Some("ops@example.net".into()),
		});
		c.documents = Box::new(docs);
		let (o, ev) = c.check("example.com").await;
		let Outcome::Seen(Seen::Record { known_keys, contact, statement, .. }) = o else { panic!() };
		assert_eq!(known_keys.iter().map(|k| k.typed().to_string()).collect::<Vec<_>>(), vec![f.old_key]);
		assert_eq!((contact.as_deref(), statement.as_deref()), (Some("ops@example.net"), Some("a.b.c")));
		assert_eq!(ev["support_document"], json!({ "host": "idp.example.net", "keys_matched": 1 }));
	}

	#[test]
	fn domains_contacts_and_addresses() {
		for good in ["example.com", "a.b-c.example", "xn--bcher-kva.example", "1.example"] { assert!(valid_domain(good), "{good}"); }
		for bad in ["", "com", "Example.com", "example..com", "-a.example", "a-.example", "exa_mple.com", "1.2.3.4", "example.com.", "a b.example", &format!("{}.example", "a".repeat(64))] {
			assert!(!valid_domain(bad), "{bad}");
		}
		assert!(valid_contact("ops@example.net") && valid_contact("Ops+dns@Example.NET"));
		for bad in ["", "ops", "@example.net", "ops@", "a@b@example.net", "ops@example", "ops @example.net", "ops@example.net\n"] { assert!(!valid_contact(bad), "{bad:?}"); }
		for private in ["127.0.0.1", "10.1.2.3", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fd00::1", "::ffff:10.0.0.1", "240.0.0.1"] {
			assert!(!is_public(private.parse().unwrap()), "{private}");
		}
		assert!(is_public("8.8.8.8".parse().unwrap()) && is_public("2606:4700::1111".parse().unwrap()));
	}
}
