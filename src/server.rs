//! The attester's DNS service: standard DNS over TCP (RFC 1035 §4.2.2),
//! answering from the attested records with answers signed on demand.
//!
//! It answers three things:
//!
//! - `TXT` for a name with an attested record: the records and their RRSIG.
//! - `TXT` for a name the attester denies: a signed denial (an empty answer
//!   with an NSEC in the authority section).
//! - `DNSKEY` for the root name: the zone key and its RRSIG.
//!
//! A `TXT` question the attester cannot answer either way right now gets
//! SERVFAIL, which a verifier must not read as a denial. Everything else is
//! refused.

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dnssec_prover::rr::Name;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::zone::{ZoneKey, MAX_DENIABLE_NAME_LEN, MAX_SIGNATURE_LIFETIME};

const TYPE_TXT: u16 = 16;
const TYPE_DNSKEY: u16 = 48;
const CLASS_IN: u16 = 1;
const RCODE_FORMERR: u16 = 1;
const RCODE_SERVFAIL: u16 = 2;
const RCODE_REFUSED: u16 = 5;
/// Connections served at once.
const MAX_CONNECTIONS: usize = 1024;
/// Queries one address may send per second, and in a burst.
const QUERIES_PER_SECOND: f64 = 10.0;
const QUERY_BURST: f64 = 40.0;
/// How long a connection may sit idle between queries.
const IDLE_TIMEOUT: Duration = Duration::from_secs(10);
/// Queries are small; anything larger is not one of ours.
const MAX_QUERY_LEN: usize = 512;

/// What the attester has to say about a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
	/// The TXT records attested at the name.
	Records(Vec<Vec<u8>>),
	/// The name has no record.
	Denied,
	/// Neither can be said right now.
	Unavailable,
}

/// What the attester currently vouches for.
pub trait Records: Send + Sync + 'static {
	/// The answer for `name` (lowercase, with a trailing dot). May run a
	/// check of the domain before answering.
	fn txt<'a>(&'a self, name: &'a str) -> Pin<Box<dyn Future<Output = Found> + Send + 'a>>;
}

/// The name of a query that needs [`Records::txt`] before it can be answered.
pub fn txt_question(msg: &[u8]) -> Option<String> {
	let q = parse_query(msg)?;
	(q.qclass == CLASS_IN && q.qtype == TYPE_TXT && q.name != ".").then_some(q.name)
}

/// A parsed query: the id, the RD flag, and the one question.
struct Query<'a> {
	id: u16,
	rd: bool,
	name: String,
	qtype: u16,
	qclass: u16,
	/// The question section, echoed verbatim in the response.
	question: &'a [u8],
}

fn parse_query(msg: &[u8]) -> Option<Query<'_>> {
	if msg.len() < 12 { return None; }
	let u16_at = |i: usize| u16::from_be_bytes([msg[i], msg[i + 1]]);
	let flags = u16_at(2);
	// A query (QR clear) with opcode 0 and exactly one question.
	if flags & 0xf800 != 0 || u16_at(4) != 1 { return None; }
	let mut pos = 12;
	let mut name = String::new();
	loop {
		let len = *msg.get(pos)? as usize;
		pos += 1;
		if len == 0 { break; }
		// No compression pointers in a question, and no label over 63 bytes.
		if len > 63 { return None; }
		let label = msg.get(pos..pos + len)?;
		// Only names the prover can represent: printable ASCII, no dots.
		if !label.iter().all(|c| c.is_ascii_graphic() && *c != b'.') { return None; }
		name.push_str(&String::from_utf8_lossy(label).to_ascii_lowercase());
		name.push('.');
		pos += len;
	}
	if name.is_empty() { name.push('.'); }
	if name.len() > 255 { return None; }
	let qtype = u16::from_be_bytes([*msg.get(pos)?, *msg.get(pos + 1)?]);
	let qclass = u16::from_be_bytes([*msg.get(pos + 2)?, *msg.get(pos + 3)?]);
	Some(Query { id: u16_at(0), rd: flags & 0x0100 != 0, name, qtype, qclass, question: &msg[12..pos + 4] })
}

/// EDNS OPT record: 1232-byte payload size, DO set.
const OPT: [u8; 11] = [0, 0, 0x29, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0];

fn response(q: &Query<'_>, rcode: u16, answer: &[u8], answers: u16, authority: &[u8], authorities: u16) -> Vec<u8> {
	// QR, AA, AD: this server is the authority for its zone and every
	// record it returns is signed.
	let flags = 0x8000 | 0x0400 | 0x0020 | if q.rd { 0x0100 } else { 0 } | rcode;
	let mut out = Vec::with_capacity(12 + q.question.len() + answer.len() + authority.len() + OPT.len());
	out.extend(q.id.to_be_bytes());
	out.extend(flags.to_be_bytes());
	out.extend(1u16.to_be_bytes());
	out.extend(answers.to_be_bytes());
	out.extend(authorities.to_be_bytes());
	out.extend(1u16.to_be_bytes());
	out.extend(q.question);
	out.extend(answer);
	out.extend(authority);
	out.extend(OPT);
	out
}

fn error(id: u16, rcode: u16) -> Vec<u8> {
	let mut out = Vec::with_capacity(12);
	out.extend(id.to_be_bytes());
	out.extend((0x8000u16 | rcode).to_be_bytes());
	out.extend([0u8; 8]);
	out
}

/// Answers one query message. Pure: no I/O. `found` is what
/// [`Records::txt`] said for the name in [`txt_question`], if there is one.
pub fn answer(key: &ZoneKey, found: Option<&Found>, msg: &[u8], now: u32) -> Vec<u8> {
	let Some(q) = parse_query(msg) else {
		let id = if msg.len() >= 2 { u16::from_be_bytes([msg[0], msg[1]]) } else { 0 };
		return error(id, RCODE_FORMERR);
	};
	let refused = || response(&q, RCODE_REFUSED, &[], 0, &[], 0);
	if q.qclass != CLASS_IN { return refused(); }
	let Ok(name) = Name::try_from(q.name.as_str()) else { return refused() };
	let lifetime = MAX_SIGNATURE_LIFETIME;
	match q.qtype {
		TYPE_DNSKEY if q.name == "." => match key.dnskey_rrset(now, lifetime) {
			Ok(rrs) => response(&q, 0, &rrs, 2, &[], 0),
			Err(_) => refused(),
		},
		TYPE_TXT if q.name != "." => match found {
			Some(Found::Records(txts)) => {
				let refs: Vec<&[u8]> = txts.iter().map(|t| t.as_slice()).collect();
				match key.txt_rrset(&name, &refs, now, lifetime) {
					Ok(rrs) => response(&q, 0, &rrs, txts.len() as u16 + 1, &[], 0),
					Err(_) => response(&q, RCODE_SERVFAIL, &[], 0, &[], 0),
				}
			},
			Some(Found::Denied) => {
				if q.name.len() > MAX_DENIABLE_NAME_LEN { return refused(); }
				match key.denial_rrset(&name, now, lifetime) {
					Ok(rrs) => response(&q, 0, &[], 0, &rrs, 2),
					Err(_) => refused(),
				}
			},
			Some(Found::Unavailable) | None => response(&q, RCODE_SERVFAIL, &[], 0, &[], 0),
		},
		_ => refused(),
	}
}

fn unix_now() -> u32 {
	SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as u32).unwrap_or(0)
}

/// A token bucket per client address.
#[derive(Default)]
struct Limiter(Mutex<HashMap<IpAddr, (f64, Instant)>>);

impl Limiter {
	fn allow(&self, ip: IpAddr) -> bool {
		let mut m = self.0.lock().unwrap();
		let now = Instant::now();
		// Forget addresses whose bucket has refilled.
		if m.len() > 10_000 { m.retain(|_, (_, t)| now.duration_since(*t).as_secs_f64() * QUERIES_PER_SECOND < QUERY_BURST); }
		let (tokens, last) = m.entry(ip).or_insert((QUERY_BURST, now));
		*tokens = (*tokens + now.duration_since(*last).as_secs_f64() * QUERIES_PER_SECOND).min(QUERY_BURST);
		*last = now;
		if *tokens < 1.0 { return false; }
		*tokens -= 1.0;
		true
	}
}

/// Serves one connection, plain TCP or TLS, until it closes or idles out.
pub async fn serve_connection<S>(mut stream: S, peer: IpAddr, key: Arc<ZoneKey>, records: Arc<dyn Records>, limiter: Arc<Limits>)
where S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin {
	loop {
		let mut len = [0u8; 2];
		match tokio::time::timeout(IDLE_TIMEOUT, stream.read_exact(&mut len)).await {
			Ok(Ok(_)) => {},
			_ => return,
		}
		let len = u16::from_be_bytes(len) as usize;
		if len > MAX_QUERY_LEN { return; }
		let mut msg = vec![0u8; len];
		match tokio::time::timeout(IDLE_TIMEOUT, stream.read_exact(&mut msg)).await {
			Ok(Ok(_)) => {},
			_ => return,
		}
		if !limiter.queries.allow(peer) { return; }
		let found = match txt_question(&msg) {
			Some(name) => Some(records.txt(&name).await),
			None => None,
		};
		let key = key.clone();
		// Signing is CPU work; keep it off the I/O threads.
		let Ok(resp) = tokio::task::spawn_blocking(move || answer(&key, found.as_ref(), &msg, unix_now())).await else { return };
		let mut framed = Vec::with_capacity(resp.len() + 2);
		framed.extend((resp.len() as u16).to_be_bytes());
		framed.extend(resp);
		if stream.write_all(&framed).await.is_err() { return; }
	}
}

/// The limits shared by every listener of one attester.
pub struct Limits {
	queries: Limiter,
	connections: Arc<tokio::sync::Semaphore>,
}

impl Default for Limits {
	fn default() -> Self { Limits { queries: Limiter::default(), connections: Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS)) } }
}

impl Limits {
	/// A slot for one more connection, or `None` when the server is full.
	pub fn connection(&self) -> Option<tokio::sync::OwnedSemaphorePermit> { self.connections.clone().try_acquire_owned().ok() }
}

/// Accepts plain-TCP connections until the listener fails.
pub async fn serve(listener: TcpListener, key: Arc<ZoneKey>, records: Arc<dyn Records>, limits: Arc<Limits>) -> std::io::Result<()> {
	loop {
		let (stream, peer) = listener.accept().await?;
		// A full server drops the connection; the client retries.
		let Some(slot) = limits.connection() else { continue };
		let (key, records, limits) = (key.clone(), records.clone(), limits.clone());
		tokio::spawn(async move {
			serve_connection(stream, peer.ip(), key, records, limits).await;
			drop(slot);
		});
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use dnssec_prover::query::{build_txt_proof_async, ProofBuilder};
	use dnssec_prover::ser::parse_rr_stream;
	use dnssec_prover::validation::verify_rr_stream_with_anchors;
	use std::collections::HashMap;

	const RECORD: &[u8] = b"v=browserid2; key=sha256:UGXzZAaZixx-5UdVLgh5xMT8hR-p7FOXYESTi-4k6UQ";

	struct Fixed(HashMap<String, Found>);
	impl Fixed {
		fn get(&self, name: &str) -> Found { self.0.get(name).cloned().unwrap_or(Found::Denied) }
	}
	impl Records for Fixed {
		fn txt<'a>(&'a self, name: &'a str) -> Pin<Box<dyn Future<Output = Found> + Send + 'a>> { Box::pin(async move { self.get(name) }) }
	}

	fn fixture() -> (Arc<ZoneKey>, Arc<Fixed>) {
		let mut m = HashMap::new();
		m.insert("_browserid.example.com.".to_string(), Found::Records(vec![RECORD.to_vec()]));
		m.insert("_browserid.unsure.example.".to_string(), Found::Unavailable);
		(Arc::new(ZoneKey::from_seed(&[9u8; 32])), Arc::new(Fixed(m)))
	}

	/// What the server does with one message, without the socket.
	fn reply(key: &ZoneKey, records: &Fixed, msg: &[u8], now: u32) -> Vec<u8> {
		let found = txt_question(msg).map(|n| records.get(&n));
		answer(key, found.as_ref(), msg, now)
	}

	async fn start() -> (std::net::SocketAddr, Arc<ZoneKey>) {
		let (key, records) = fixture();
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let addr = listener.local_addr().unwrap();
		tokio::spawn(serve(listener, key.clone(), records, Arc::new(Limits::default())));
		(addr, key)
	}

	/// The client here is the prover's own proof builder: the code a
	/// verifier uses against any DNS server.
	#[tokio::test(flavor = "multi_thread")]
	async fn a_standard_proof_builder_gets_a_valid_answer() {
		let (addr, key) = start().await;
		let name = Name::try_from("_browserid.example.com.").unwrap();
		let (proof, _ttl) = build_txt_proof_async(addr, &name).await.expect("proof");
		let rrs = parse_rr_stream(&proof).unwrap();
		let v = verify_rr_stream_with_anchors(&rrs, &[key.anchor()]).expect("valid");
		let found = v.resolve_name(&name);
		assert_eq!(found.len(), 1);
		assert!(!v.nsec_proves_no_data(&name, TYPE_TXT));
		let now = unix_now() as u64;
		assert!(v.valid_from <= now && now < v.expires && v.expires - now <= MAX_SIGNATURE_LIFETIME as u64);
	}

	#[tokio::test(flavor = "multi_thread")]
	async fn a_standard_proof_builder_gets_a_valid_denial() {
		let (addr, key) = start().await;
		// Mixed case in the query still names the same record.
		let name = Name::try_from("_browserid.Unknown.example.").unwrap();
		let (proof, _ttl) = build_txt_proof_async(addr, &name).await.expect("proof");
		let rrs = parse_rr_stream(&proof).unwrap();
		let v = verify_rr_stream_with_anchors(&rrs, &[key.anchor()]).expect("valid");
		let lower = Name::try_from("_browserid.unknown.example.").unwrap();
		assert!(v.nsec_proves_no_data(&lower, TYPE_TXT));
		assert!(v.resolve_name(&lower).is_empty());
	}

	fn query(name: &str, qtype: u16) -> Vec<u8> {
		let (_, q) = ProofBuilder::new(&Name::try_from(name).unwrap(), qtype);
		q.to_vec()
	}

	fn rcode(resp: &[u8]) -> u8 { resp[3] & 0x0f }
	fn counts(resp: &[u8]) -> (u16, u16) {
		(u16::from_be_bytes([resp[6], resp[7]]), u16::from_be_bytes([resp[8], resp[9]]))
	}

	#[test]
	fn answers_only_what_it_serves() {
		let (key, records) = fixture();
		let ask = |name: &str, ty: u16| reply(&key, &records, &query(name, ty), 1_800_000_000);
		assert_eq!((rcode(&ask("_browserid.example.com.", 16)), counts(&ask("_browserid.example.com.", 16))), (0, (2, 0)));
		assert_eq!((rcode(&ask("_browserid.other.example.", 16)), counts(&ask("_browserid.other.example.", 16))), (0, (0, 2)));
		assert_eq!((rcode(&ask(".", 48)), counts(&ask(".", 48))), (0, (2, 0)));
		// Other types, DNSKEY below the root, and TXT at the root are refused.
		assert_eq!(rcode(&ask("_browserid.example.com.", 1)), 5);
		assert_eq!(rcode(&ask("example.com.", 48)), 5);
		assert_eq!(rcode(&ask(".", 16)), 5);
		// "Cannot say" is a server failure, with nothing signed.
		assert_eq!((rcode(&ask("_browserid.unsure.example.", 16)), counts(&ask("_browserid.unsure.example.", 16))), (2, (0, 0)));
	}

	#[tokio::test(flavor = "multi_thread")]
	async fn a_proof_builder_gets_no_proof_when_the_attester_cannot_say() {
		let (addr, _) = start().await;
		let name = Name::try_from("_browserid.unsure.example.").unwrap();
		assert!(build_txt_proof_async(addr, &name).await.is_err());
	}

	#[test]
	fn a_client_is_cut_off_after_a_burst() {
		let l = Limiter::default();
		let ip: IpAddr = "192.0.2.1".parse().unwrap();
		assert!((0..QUERY_BURST as usize).all(|_| l.allow(ip)));
		assert!(!l.allow(ip));
		assert!(l.allow("192.0.2.2".parse().unwrap()));
	}

	#[test]
	fn malformed_queries_get_an_error_not_a_panic() {
		let (key, records) = fixture();
		let good = query("_browserid.example.com.", 16);
		for bad in [&good[..5], &good[..14], &[][..]] {
			assert_eq!(rcode(&reply(&key, &records, bad, 0)), 1);
		}
		// A response is not a query.
		let mut resp = good.clone();
		resp[2] |= 0x80;
		assert_eq!(rcode(&reply(&key, &records, &resp, 0)), 1);
		// Every truncation and every single-byte change is handled.
		for i in 0..good.len() {
			let _ = reply(&key, &records, &good[..i], 0);
			let mut m = good.clone();
			m[i] ^= 0xff;
			let _ = reply(&key, &records, &m, 0);
		}
	}
}
