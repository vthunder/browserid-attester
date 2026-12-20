//! `browserid-attester keygen <file>` makes a key; `serve` runs the
//! attester; `probe` runs a remote network location for one; `forget
//! <domain>` drops what a stopped attester remembers for a domain. Configuration
//! is by environment variable: see the README.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use browserid_attester::check::{Checker, Here, Https, Location, Probe, ResolverChain};
use browserid_attester::http::{attester, key_document, probe_routes, ProbeState};
use browserid_attester::lookup::{Tcp, ROOT_SERVERS};
use browserid_attester::notice::Smtp;
use browserid_attester::server::{serve, serve_connection, Limits, Records};
use browserid_attester::service::{NoNotices, Notifier, Service, Settings};
use browserid_attester::store::Store;
use browserid_attester::zone::ZoneKey;
use tokio::net::TcpListener;
use tokio_rustls::rustls;

type Res<T> = Result<T, String>;

fn env(name: &str) -> Option<String> { std::env::var(name).ok().filter(|v| !v.is_empty()) }
fn env_or(name: &str, default: &str) -> String { env(name).unwrap_or_else(|| default.to_string()) }
fn addr(name: &str, default: &str) -> Res<SocketAddr> { env_or(name, default).parse().map_err(|e| format!("{name}: {e}")) }
fn roots() -> Vec<IpAddr> { ROOT_SERVERS.iter().map(|a| IpAddr::V4(*a)).collect() }

fn load_key(path: &Path) -> Res<ZoneKey> {
	let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
	let hex = text.trim();
	if hex.len() != 64 || !hex.is_ascii() { return Err(format!("{}: expected 64 hex characters", path.display())); }
	let mut seed = [0u8; 32];
	for (i, b) in seed.iter_mut().enumerate() {
		*b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| format!("{}: not hex", path.display()))?;
	}
	Ok(ZoneKey::from_seed(&seed))
}

fn keygen(path: &Path) -> Res<()> {
	use std::io::{Read, Write};
	let mut seed = [0u8; 32];
	std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut seed)).map_err(|e| format!("/dev/urandom: {e}"))?;
	let hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
	let mut opts = std::fs::OpenOptions::new();
	opts.write(true).create_new(true);
	#[cfg(unix)]
	std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
	let mut f = opts.open(path).map_err(|e| format!("{}: {e}", path.display()))?;
	writeln!(f, "{hex}").map_err(|e| e.to_string())?;
	// Only the public half is printed.
	println!("{}", serde_json::to_string_pretty(&key_document(&ZoneKey::from_seed(&seed))).unwrap());
	Ok(())
}

fn tls_acceptor(cert: &Path, key: &Path) -> Res<tokio_rustls::TlsAcceptor> {
	let open = |p: &Path| std::fs::File::open(p).map(std::io::BufReader::new).map_err(|e| format!("{}: {e}", p.display()));
	let certs = rustls_pemfile::certs(&mut open(cert)?).collect::<Result<Vec<_>, _>>().map_err(|e| format!("{}: {e}", cert.display()))?;
	let key = rustls_pemfile::private_key(&mut open(key)?).map_err(|e| e.to_string())?.ok_or("no private key in the TLS key file")?;
	// The ring provider has no post-quantum key exchange. The answers are
	// signed with ML-DSA whatever the transport; TLS here is for privacy.
	#[allow(deprecated)]
	let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
		.with_safe_default_protocol_versions()
		.map_err(|e| e.to_string())?
		.with_no_client_auth()
		.with_single_cert(certs, key)
		.map_err(|e| e.to_string())?;
	Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

/// DNS over TLS. The certificate files are read again every 12 hours, so a
/// renewed certificate is picked up without a restart.
async fn serve_tls(listener: TcpListener, cert: PathBuf, key_path: PathBuf, key: Arc<ZoneKey>, records: Arc<dyn Records>, limits: Arc<Limits>) -> std::io::Result<()> {
	let mut acceptor = tls_acceptor(&cert, &key_path).map_err(std::io::Error::other)?;
	let mut loaded = tokio::time::Instant::now();
	loop {
		let (stream, peer) = listener.accept().await?;
		if loaded.elapsed() > Duration::from_secs(12 * 3600) {
			match tls_acceptor(&cert, &key_path) {
				Ok(a) => acceptor = a,
				Err(e) => eprintln!("TLS certificate not reloaded: {e}"),
			}
			loaded = tokio::time::Instant::now();
		}
		let Some(slot) = limits.connection() else { continue };
		let (acceptor, key, records, limits) = (acceptor.clone(), key.clone(), records.clone(), limits.clone());
		tokio::spawn(async move {
			if let Ok(Ok(tls)) = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)).await {
				serve_connection(tls, peer.ip(), key, records, limits).await;
			}
			drop(slot);
		});
	}
}

async fn run_serve() -> Res<()> {
	let key = Arc::new(load_key(Path::new(&env("ATTESTER_KEY_FILE").ok_or("ATTESTER_KEY_FILE is not set")?))?);
	let data = PathBuf::from(env_or("ATTESTER_DATA", "data"));
	let store = Store::open(&data).map_err(|e| format!("{}: {e}", data.display()))?;

	let mut locations: Vec<Box<dyn Location>> = vec![Box::new(Here { name: env_or("ATTESTER_LOCATION", "local"), net: Box::new(Tcp), roots: roots() })];
	if let Some(probes) = env("ATTESTER_PROBES") {
		let token = env("ATTESTER_PROBE_TOKEN").ok_or("ATTESTER_PROBES is set but ATTESTER_PROBE_TOKEN is not")?;
		let http = reqwest::Client::builder().timeout(Duration::from_secs(60)).build().map_err(|e| e.to_string())?;
		for p in probes.split(',') {
			let (name, url) = p.trim().split_once('=').ok_or("ATTESTER_PROBES: expected name=url,name=url")?;
			if !url.starts_with("https://") { return Err(format!("ATTESTER_PROBES: {name} is not an https URL")); }
			locations.push(Box::new(Probe { name: name.into(), url: url.into(), token: token.clone(), http: http.clone() }));
		}
	}
	let names: Vec<&str> = locations.iter().map(|l| l.name()).collect();
	eprintln!("network locations: {}", names.join(", "));
	if locations.len() < 2 { eprintln!("warning: one network location only; the agreement check is not in effect"); }

	let checker = Checker { locations, chain: Box::new(ResolverChain(addr("ATTESTER_RESOLVER", "8.8.8.8:53")?)), documents: Box::new(Https) };
	let settings = Settings { hold_file: Some(env("ATTESTER_HOLD_FILE").map(PathBuf::from).unwrap_or_else(|| data.join("hold.json"))), ..Settings::default() };
	let public_url = env("ATTESTER_PUBLIC_URL");
	let notifier: Box<dyn Notifier> = match (env("ATTESTER_SMTP_URL"), env("ATTESTER_NOTICE_FROM")) {
		(Some(url), Some(from)) => Box::new(Smtp::new(&url, &from, public_url.map(|u| format!("{}/log", u.trim_end_matches('/'))))?),
		_ => {
			eprintln!("warning: ATTESTER_SMTP_URL and ATTESTER_NOTICE_FROM are not both set; no notices will be sent");
			Box::new(NoNotices)
		},
	};
	let service = Arc::new(Service::new(checker, store, settings, notifier));
	let records: Arc<dyn Records> = service.clone();
	let limits = Arc::new(Limits::default());

	let dns = TcpListener::bind(addr("ATTESTER_DNS_LISTEN", "0.0.0.0:53")?).await.map_err(|e| format!("DNS listener: {e}"))?;
	eprintln!("DNS over TCP on {}", dns.local_addr().map_err(|e| e.to_string())?);
	let dns = tokio::spawn(serve(dns, key.clone(), records.clone(), limits.clone()));

	let dot = match env("ATTESTER_DOT_LISTEN") {
		Some(a) => {
			let cert = PathBuf::from(env("ATTESTER_TLS_CERT").ok_or("ATTESTER_DOT_LISTEN needs ATTESTER_TLS_CERT")?);
			let tls_key = PathBuf::from(env("ATTESTER_TLS_KEY").ok_or("ATTESTER_DOT_LISTEN needs ATTESTER_TLS_KEY")?);
			tls_acceptor(&cert, &tls_key)?;
			let l = TcpListener::bind(a.parse::<SocketAddr>().map_err(|e| format!("ATTESTER_DOT_LISTEN: {e}"))?).await.map_err(|e| format!("DoT listener: {e}"))?;
			eprintln!("DNS over TLS on {a}");
			tokio::spawn(serve_tls(l, cert, tls_key, key.clone(), records, limits))
		},
		None => tokio::spawn(std::future::pending()),
	};

	let http = TcpListener::bind(addr("ATTESTER_HTTP_LISTEN", &format!("0.0.0.0:{}", env_or("PORT", "5000")))?).await.map_err(|e| format!("HTTP listener: {e}"))?;
	eprintln!("HTTP on {}", http.local_addr().map_err(|e| e.to_string())?);
	let routes = attester(service.clone(), key);
	let web = tokio::spawn(async move { axum::serve(http, routes).await });
	tokio::spawn(service.clone().run_schedule());

	let result = tokio::select! {
		r = dns => Err(format!("DNS listener stopped: {r:?}")),
		r = dot => Err(format!("DoT listener stopped: {r:?}")),
		r = web => Err(format!("HTTP listener stopped: {r:?}")),
		_ = shutdown() => Ok(()),
	};
	// Keep the times of the last checks.
	if let Err(e) = service.store.lock().unwrap().flush() { eprintln!("state write failed: {e}"); }
	result
}

/// Drops what is remembered for a domain. The attester must be stopped:
/// the log has one writer.
fn forget(domain: &str) -> Res<()> {
	let domain = domain.trim_end_matches('.').to_ascii_lowercase();
	let data = PathBuf::from(env_or("ATTESTER_DATA", "data"));
	let mut store = Store::open(&data).map_err(|e| match e.kind() {
		std::io::ErrorKind::WouldBlock => format!("{}: {e}. Stop the attester, run this, and start it again", data.display()),
		_ => format!("{}: {e}", data.display()),
	})?;
	let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
	match store.forget(&domain, now).map_err(|e| format!("log write: {e}"))? {
		None => Err(format!("nothing is remembered for {domain}")),
		Some(d) => {
			let keys = |a: &browserid_attester::policy::Attested| a.keys.join(", ");
			if let Some(a) = d.attested.as_ref().or(d.previous.as_ref().map(|p| &p.attested)) { println!("forgotten: {}", keys(a)); }
			if let Some(p) = &d.pending { println!("was waiting: {}", p.keys.join(", ")); }
			println!("{domain}: the next record seen is signed as a first record");
			Ok(())
		},
	}
}

async fn run_probe() -> Res<()> {
	let token = env("ATTESTER_PROBE_TOKEN").ok_or("ATTESTER_PROBE_TOKEN is not set")?;
	if token.len() < 32 { return Err("ATTESTER_PROBE_TOKEN must be at least 32 characters".into()); }
	let http = TcpListener::bind(addr("ATTESTER_HTTP_LISTEN", &format!("0.0.0.0:{}", env_or("PORT", "5000")))?).await.map_err(|e| format!("HTTP listener: {e}"))?;
	eprintln!("probe on {}", http.local_addr().map_err(|e| e.to_string())?);
	let routes = probe_routes(ProbeState { net: Box::new(Tcp), roots: roots(), token, slots: tokio::sync::Semaphore::new(16) });
	tokio::select! {
		r = axum::serve(http, routes) => r.map_err(|e| e.to_string()),
		_ = shutdown() => Ok(()),
	}
}

async fn shutdown() {
	#[cfg(unix)]
	{
		use tokio::signal::unix::{signal, SignalKind};
		let mut term = signal(SignalKind::terminate()).expect("signal handler");
		tokio::select! {
			_ = term.recv() => {},
			_ = tokio::signal::ctrl_c() => {},
		}
	}
	#[cfg(not(unix))]
	let _ = tokio::signal::ctrl_c().await;
}

#[tokio::main]
async fn main() {
	let args: Vec<String> = std::env::args().skip(1).collect();
	let result = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
		["keygen", path] => keygen(Path::new(path)),
		["key"] => env("ATTESTER_KEY_FILE").ok_or("ATTESTER_KEY_FILE is not set".to_string()).and_then(|p| load_key(Path::new(&p))).map(|k| println!("{}", serde_json::to_string_pretty(&key_document(&k)).unwrap())),
		["serve"] => run_serve().await,
		["forget", domain] => forget(domain),
		["probe"] => run_probe().await,
		// One image, two roles: the container's command is `run`, and the
		// deployment picks the role.
		["run"] => match env_or("ATTESTER_MODE", "serve").as_str() {
			"serve" => run_serve().await,
			"probe" => run_probe().await,
			other => Err(format!("ATTESTER_MODE: expected serve or probe, got {other}")),
		},
		_ => Err("usage: browserid-attester keygen <file> | key | serve | probe | run | forget <domain>".into()),
	};
	if let Err(e) = result {
		eprintln!("{e}");
		std::process::exit(1);
	}
}
