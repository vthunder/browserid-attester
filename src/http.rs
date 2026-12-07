//! The attester's HTTP interface: its key, the public log, a domain's
//! state, and (for other attester hosts) the probe.

use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::Deserialize;
use serde_json::json;

use crate::check::valid_domain;
use crate::lookup::{sight, Exchange};
use crate::service::Service;
use crate::zone::ZoneKey;

/// The most log lines one request returns.
const MAX_LOG_LINES: usize = 1000;

fn unix_now() -> i64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0) }

/// What `GET /key` returns: the key in each form a verifier pins.
pub fn key_document(key: &ZoneKey) -> serde_json::Value {
	let (k, ds) = (key.dnskey(), key.anchor());
	json!({
		"typed_key": format!("mldsa44:{}", URL_SAFE_NO_PAD.encode(key.public_key())),
		"dnskey": { "flags": k.flags, "protocol": k.protocol, "algorithm": k.alg, "key_tag": ds.key_tag, "public_key": STANDARD.encode(&k.pubkey) },
		"ds": { "key_tag": ds.key_tag, "algorithm": ds.alg, "digest_type": ds.digest_type, "digest": ds.digest.iter().map(|b| format!("{b:02x}")).collect::<String>() },
	})
}

#[derive(Clone)]
struct App {
	service: Arc<Service>,
	key: Arc<ZoneKey>,
}

#[derive(Deserialize)]
struct LogQuery {
	#[serde(default)]
	from: u64,
	limit: Option<usize>,
}

async fn log(State(app): State<App>, Query(q): Query<LogQuery>) -> Response {
	let limit = q.limit.unwrap_or(MAX_LOG_LINES).min(MAX_LOG_LINES);
	let lines = tokio::task::spawn_blocking(move || app.service.store.lock().unwrap().read_log(q.from, limit)).await;
	match lines {
		Ok(Ok(lines)) => {
			let mut body = lines.join("\n");
			if !body.is_empty() { body.push('\n'); }
			([(header::CONTENT_TYPE, "application/x-ndjson")], body).into_response()
		},
		_ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
	}
}

async fn head(State(app): State<App>) -> Response {
	let head = tokio::task::spawn_blocking(move || app.service.store.lock().unwrap().head(&app.key, unix_now())).await;
	match head {
		Ok(h) => Json(h).into_response(),
		Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
	}
}

async fn domain(State(app): State<App>, Path(d): Path<String>) -> Response {
	let d = d.to_ascii_lowercase();
	if !valid_domain(&d) { return StatusCode::BAD_REQUEST.into_response(); }
	// Reports state only: asking here never starts a check.
	Json(app.service.status(&d)).into_response()
}

const INDEX: &str = "BrowserID attester\n\nGET /key            the attester key\nGET /log?from=N     the public log, one JSON entry per line\nGET /log/head       the signed log head\nGET /domain/<name>  what the attester currently says about a domain\n\nDNS: TXT _browserid.<domain>. over TCP\n";

/// The attester's public routes.
pub fn attester(service: Arc<Service>, key: Arc<ZoneKey>) -> Router {
	let doc = key_document(&key);
	Router::new()
		.route("/", get(|| async { INDEX }))
		.route("/healthz", get(|| async { "ok" }))
		.route("/key", get(move || async move { Json(doc) }))
		.route("/log", get(log))
		.route("/log/head", get(head))
		.route("/domain/:name", get(domain))
		.with_state(App { service, key })
}

/// A probe: reads records for an attester elsewhere.
pub struct ProbeState {
	pub net: Box<dyn Exchange>,
	pub roots: Vec<IpAddr>,
	pub token: String,
	/// Lookups that may run at once.
	pub slots: tokio::sync::Semaphore,
}

fn same(a: &[u8], b: &[u8]) -> bool { a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0 }

#[derive(Deserialize)]
struct ProbeQuery {
	domain: String,
}

async fn probe(State(p): State<Arc<ProbeState>>, headers: HeaderMap, Query(q): Query<ProbeQuery>) -> Response {
	let given = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
	if p.token.is_empty() || !same(given.as_bytes(), p.token.as_bytes()) { return StatusCode::UNAUTHORIZED.into_response(); }
	if !valid_domain(&q.domain) { return StatusCode::BAD_REQUEST.into_response(); }
	let Ok(_slot) = p.slots.try_acquire() else { return StatusCode::TOO_MANY_REQUESTS.into_response() };
	match sight(&*p.net, &p.roots, &q.domain).await {
		Ok(s) => Json(s).into_response(),
		Err(e) => (StatusCode::BAD_GATEWAY, e).into_response(),
	}
}

/// The probe's only route (and a health check).
pub fn probe_routes(state: ProbeState) -> Router {
	Router::new().route("/healthz", get(|| async { "ok" })).route("/probe", get(probe)).with_state(Arc::new(state))
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::check::{Location, Probe};
	use crate::lookup::tests::{ip, Net};

	async fn serve(router: Router) -> String {
		let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let addr = l.local_addr().unwrap();
		tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
		format!("http://{addr}")
	}

	#[tokio::test]
	async fn an_attester_reads_through_a_probe() {
		let mut net = Net::simple(true);
		net.txt("example.com.", "_browserid.example.com.", &["v=browserid2; key=sha256:x"]);
		net.zone("dead.com.", &[5, 6]);
		net.delegate("com.", "dead.com.", &[("ns1.dead.com.", Some(5)), ("ns2.dead.com.", Some(6))], false);
		net.down.lock().unwrap().extend([ip(5), ip(6)]);
		let url = serve(probe_routes(ProbeState { net: Box::new(net), roots: vec![ip(1)], token: "s3cret".into(), slots: tokio::sync::Semaphore::new(4) })).await;
		let probe = |token: &str| Probe { name: "far".into(), url: url.clone(), token: token.into(), http: reqwest::Client::new() };
		let s = probe("s3cret").sight("example.com").await.unwrap();
		assert_eq!((s.records, s.signed, s.servers.len()), (vec!["v=browserid2; key=sha256:x".to_string()], true, 2));
		assert!(probe("wrong").sight("example.com").await.unwrap_err().starts_with("401"));
		assert!(probe("").sight("example.com").await.unwrap_err().starts_with("401"));
		assert!(probe("s3cret").sight("Not A Domain").await.unwrap_err().starts_with("400"));
		// A lookup that fails at the probe is an error at the attester, with the reason.
		let e = probe("s3cret").sight("dead.com").await.unwrap_err();
		assert!(e.starts_with("502") && e.contains("connection refused"), "{e}");
		// A domain that does not exist is an answer, not an error.
		assert!(probe("s3cret").sight("example.org").await.unwrap().records.is_empty());
	}

	#[tokio::test]
	async fn the_public_routes_serve_key_log_head_and_state() {
		use crate::check::tests::{FakeChain, FakeDocs};
		use crate::check::{Checker, Here};
		use crate::service::{NoNotices, Settings};
		use crate::store::{Head, Store, HEAD_CONTEXT};
		use ml_dsa::MlDsa44;

		let dir = std::env::temp_dir().join(format!("attester-http-{}", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		let mut net = Net::simple(false);
		net.txt("example.com.", "_browserid.example.com.", &[crate::check::tests::REC]);
		let checker = Checker {
			locations: vec![Box::new(Here { name: "here".into(), net: Box::new(net), roots: vec![ip(1)] })],
			chain: Box::new(FakeChain::default()),
			documents: Box::new(FakeDocs::default()),
		};
		let service = Arc::new(Service::new(checker, Store::open(&dir).unwrap(), Settings::default(), Box::new(NoNotices)));
		let key = Arc::new(ZoneKey::from_seed(&[3u8; 32]));
		let url = serve(attester(service.clone(), key.clone())).await;
		let http = reqwest::Client::new();
		let get = |path: &str| { let (http, u) = (http.clone(), format!("{url}{path}")); async move { http.get(u).send().await.unwrap() } };

		// Asking over HTTP does not start a check.
		let before: serde_json::Value = get("/domain/example.com").await.json().await.unwrap();
		assert_eq!(before["answer"], "unavailable");
		service.lookup("example.com").await;
		let after: serde_json::Value = get("/domain/Example.com").await.json().await.unwrap();
		assert_eq!((after["answer"].as_str(), after["attested"]["record"].as_str()), (Some("signed"), Some(crate::check::tests::REC)));
		assert_eq!(get("/domain/nope").await.status(), 400);

		let log = get("/log").await.text().await.unwrap();
		assert_eq!(log.lines().count(), 1);
		assert_eq!(get("/log?from=1").await.text().await.unwrap(), "");

		let head: Head = get("/log/head").await.json().await.unwrap();
		assert_eq!(head.size, 1);
		let doc: serde_json::Value = get("/key").await.json().await.unwrap();
		let typed = doc["typed_key"].as_str().unwrap().strip_prefix("mldsa44:").unwrap();
		let pk = URL_SAFE_NO_PAD.decode(typed).unwrap();
		assert_eq!(pk, STANDARD.decode(doc["dnskey"]["public_key"].as_str().unwrap()).unwrap());
		let vk = ml_dsa::VerifyingKey::<MlDsa44>::decode(<&ml_dsa::EncodedVerifyingKey<MlDsa44>>::try_from(&pk[..]).unwrap());
		let sig: Vec<u8> = (0..head.signature.len() / 2).map(|i| u8::from_str_radix(&head.signature[2 * i..2 * i + 2], 16).unwrap()).collect();
		let sig = ml_dsa::Signature::<MlDsa44>::try_from(&sig[..]).unwrap();
		assert!(vk.verify_with_context(&Head::signed_bytes(head.size, &head.hash, head.time), HEAD_CONTEXT, &sig));
		let _ = std::fs::remove_dir_all(&dir);
	}
}
