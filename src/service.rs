//! The running attester: answers DNS questions from checked state, checks a
//! domain the first time it is asked about, re-checks known domains on a
//! schedule, and records every change.
//!
//! What a query gets:
//!
//! - A domain with a signed record, checked within [`Settings::stale_after`]:
//!   the record.
//! - A domain checked and found to have no record, or denied by the change
//!   rules: a denial.
//! - Anything the attester cannot vouch for right now (a check that failed,
//!   state too old, too many checks running): "unavailable", which the DNS
//!   server turns into SERVFAIL. A verifier must not read it as a denial.

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use serde_json::Value;

use crate::check::{valid_domain, Checker, Outcome};
use crate::policy::{self, Event, Rules};
use crate::server::{Found, Records};
use crate::store::{Kept, Store};

/// Tells a domain's contact what changed.
pub trait Notifier: Send + Sync {
	fn notify(&self, to: &str, domain: &str, events: &[Event]);
}

/// Sends nothing.
pub struct NoNotices;
impl Notifier for NoNotices {
	fn notify(&self, _to: &str, _domain: &str, _events: &[Event]) {}
}

/// Durations are in seconds.
pub struct Settings {
	pub rules: Rules,
	/// How often a domain with state is checked again.
	pub recheck_every: i64,
	/// How old a domain's last successful check may be before the attester
	/// stops answering for it.
	pub stale_after: i64,
	/// How long "no record" is remembered for a domain with no state.
	pub negative_ttl: i64,
	/// How long a failed check is remembered before another is tried.
	pub retry_after: i64,
	/// Checks that may run at once.
	pub max_checks: usize,
	/// The hold list: a JSON object from domain to the key sets an operator
	/// has approved for it, e.g. `{"example.com": [["sha256:..."]]}`. Read
	/// at every check, so an edit takes effect without a restart.
	pub hold_file: Option<PathBuf>,
}

impl Default for Settings {
	fn default() -> Self {
		Settings { rules: Rules::default(), recheck_every: 3600, stale_after: 86400, negative_ttl: 300, retry_after: 60, max_checks: 16, hold_file: None }
	}
}

/// The most stateless domains remembered at once.
const MAX_REMEMBERED: usize = 100_000;

pub struct Service {
	pub checker: Checker,
	pub store: Mutex<Store>,
	pub settings: Settings,
	pub notifier: Box<dyn Notifier>,
	pub now: Box<dyn Fn() -> i64 + Send + Sync>,
	/// For domains with no state: what to answer, until when. Also holds
	/// "tried and failed" for domains with state, as `Unavailable`.
	remembered: Mutex<HashMap<String, (i64, Found)>>,
	/// One check per domain at a time.
	running: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
	checks: tokio::sync::Semaphore,
}

/// A domain's state as the HTTP interface shows it.
#[derive(Debug, serde::Serialize)]
pub struct Status {
	pub domain: String,
	/// `signed`, `denied` or `unavailable`.
	pub answer: &'static str,
	pub checked: Option<i64>,
	#[serde(flatten)]
	pub state: Option<policy::Domain>,
}

impl Service {
	pub fn new(checker: Checker, store: Store, settings: Settings, notifier: Box<dyn Notifier>) -> Service {
		let checks = tokio::sync::Semaphore::new(settings.max_checks);
		let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
		Service { checker, store: Mutex::new(store), settings, notifier, now: Box::new(now), remembered: Mutex::default(), running: Mutex::default(), checks }
	}

	/// The held domain's approved key sets, or `None` if it is not held.
	/// A hold file that cannot be read holds every domain: nothing new is
	/// signed until it is fixed.
	fn hold(&self, domain: &str) -> Option<Vec<Vec<String>>> {
		let path = self.settings.hold_file.as_ref()?;
		let text = match std::fs::read(path) {
			Ok(t) => t,
			Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
			Err(e) => {
				eprintln!("hold list {}: {e}; holding every domain", path.display());
				return Some(Vec::new());
			},
		};
		match serde_json::from_slice::<HashMap<String, Vec<Vec<String>>>>(&text) {
			Ok(mut m) => m.remove(domain),
			Err(e) => {
				eprintln!("hold list {}: {e}; holding every domain", path.display());
				Some(Vec::new())
			},
		}
	}

	/// What the stored state says, without checking anything.
	fn answer(&self, domain: &str, now: i64) -> Found {
		if let Some(kept) = self.store.lock().unwrap().get(domain) {
			if now - kept.checked > self.settings.stale_after { return Found::Unavailable; }
			return match &kept.domain.attested {
				Some(a) => Found::Records(vec![a.record.clone().into_bytes()]),
				None => Found::Denied,
			};
		}
		match self.remembered.lock().unwrap().get(domain) {
			Some((until, found)) if now < *until => found.clone(),
			_ => Found::Unavailable,
		}
	}

	/// Whether a check is due: there is nothing recent to go on.
	fn due(&self, domain: &str, now: i64, max_age: i64) -> bool {
		let tried = self.remembered.lock().unwrap().get(domain).is_some_and(|(until, _)| now < *until);
		if tried { return false; }
		self.store.lock().unwrap().get(domain).is_none_or(|k| now - k.checked >= max_age)
	}

	fn remember(&self, domain: &str, until: i64, found: Found) {
		let mut m = self.remembered.lock().unwrap();
		if m.len() >= MAX_REMEMBERED {
			let now = (self.now)();
			m.retain(|_, (until, _)| now < *until);
			if m.len() >= MAX_REMEMBERED { m.clear(); }
		}
		m.insert(domain.to_string(), (until, found));
	}

	/// Checks `domain` if a check is due, and applies the result.
	pub async fn refresh(&self, domain: &str, max_age: i64) {
		let lock = self.running.lock().unwrap().entry(domain.to_string()).or_default().clone();
		let guard = lock.lock().await;
		if self.due(domain, (self.now)(), max_age) {
			// Too many checks running: this one is not made, and the answer
			// stays whatever the state supports.
			if let Ok(_slot) = self.checks.try_acquire() {
				let (outcome, evidence) = self.checker.check(domain).await;
				self.apply(domain, outcome, evidence);
			}
		}
		drop(guard);
		let mut running = self.running.lock().unwrap();
		if running.get(domain).is_some_and(|l| Arc::strong_count(l) <= 2) { running.remove(domain); }
	}

	fn apply(&self, domain: &str, outcome: Outcome, evidence: Value) {
		let now = (self.now)();
		let seen = match outcome {
			Outcome::Seen(seen) => seen,
			Outcome::Unknown(why) => {
				eprintln!("check {domain}: {why}");
				self.remember(domain, now + self.settings.retry_after, Found::Unavailable);
				return;
			},
		};
		let held = self.hold(domain);
		let mut store = self.store.lock().unwrap();
		let before = store.get(domain).map(|k| k.domain.clone()).unwrap_or_default();
		let step = policy::step(domain, before, seen, now, &self.settings.rules, held.as_deref());
		let stateless = step.domain.is_empty();
		if let Err(e) = store.commit(domain, Kept { domain: step.domain, checked: now }, &step.events, &evidence, now) {
			// Nothing is signed that the log does not show.
			eprintln!("log write for {domain} failed: {e}");
			drop(store);
			self.remember(domain, now + self.settings.retry_after, Found::Unavailable);
			return;
		}
		drop(store);
		let mut remembered = self.remembered.lock().unwrap();
		remembered.remove(domain);
		drop(remembered);
		if stateless { self.remember(domain, now + self.settings.negative_ttl, Found::Denied); }
		for e in &step.events { eprintln!("{domain}: {}", serde_json::to_string(e).unwrap_or_default()); }
		if let (Some(to), false) = (&step.notify, step.events.is_empty()) { self.notifier.notify(to, domain, &step.events); }
	}

	/// The answer for a domain, checking it first if there is nothing to go on.
	pub async fn lookup(&self, domain: &str) -> Found {
		let now = (self.now)();
		let has_state = self.store.lock().unwrap().get(domain).is_some();
		// A known domain is re-checked by the schedule, not by queries,
		// unless its state has gone stale.
		let max_age = if has_state { self.settings.stale_after } else { 0 };
		if self.due(domain, now, max_age) { self.refresh(domain, max_age).await; }
		self.answer(domain, (self.now)())
	}

	pub fn status(&self, domain: &str) -> Status {
		let now = (self.now)();
		let answer = match self.answer(domain, now) {
			Found::Records(_) => "signed",
			Found::Denied => "denied",
			Found::Unavailable => "unavailable",
		};
		let kept = self.store.lock().unwrap().get(domain).cloned();
		Status { domain: domain.to_string(), answer, checked: kept.as_ref().map(|k| k.checked), state: kept.map(|k| k.domain) }
	}

	/// One pass of the schedule: re-checks every domain whose last check is
	/// older than [`Settings::recheck_every`]. Returns how many were due.
	pub async fn recheck_due(&self) -> usize {
		let now = (self.now)();
		let due: Vec<String> = {
			let store = self.store.lock().unwrap();
			store.domains().filter(|(_, k)| now - k.checked >= self.settings.recheck_every).map(|(d, _)| d.clone()).collect()
		};
		let n = due.len();
		futures_util::future::join_all(due.chunks(8).map(|chunk| async move {
			for d in chunk { self.refresh(d, self.settings.recheck_every).await; }
		}))
		.await;
		if n > 0 {
			if let Err(e) = self.store.lock().unwrap().flush() { eprintln!("state write failed: {e}"); }
		}
		n
	}

	/// Runs the schedule forever.
	pub async fn run_schedule(self: Arc<Self>) {
		loop {
			tokio::time::sleep(std::time::Duration::from_secs(60)).await;
			self.recheck_due().await;
		}
	}
}

/// `_browserid.<domain>.` → `<domain>`, if the domain is one the attester looks at.
pub fn domain_of(name: &str) -> Option<&str> {
	let d = name.strip_prefix("_browserid.")?.strip_suffix('.')?;
	valid_domain(d).then_some(d)
}

impl Records for Service {
	fn txt<'a>(&'a self, name: &'a str) -> Pin<Box<dyn Future<Output = Found> + Send + 'a>> {
		Box::pin(async move {
			match domain_of(name) {
				Some(domain) => self.lookup(domain).await,
				// The zone holds nothing but issuer records.
				None => Found::Denied,
			}
		})
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::check::tests::{FakeChain, FakeDocs, REC};
	use crate::check::{Location, SupportDocument};
	use crate::lookup::Sighting;
	use crate::policy::{DeniedWhy, Why};
	use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

	const REC2: &str = "v=browserid2; key=sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
	const KEY2: &str = "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

	/// A location whose view of the world the test rewrites.
	#[derive(Default)]
	struct World {
		records: Mutex<HashMap<String, Vec<String>>>,
		broken: Mutex<bool>,
		asked: AtomicUsize,
	}
	struct View(Arc<World>);
	impl Location for View {
		fn name(&self) -> &str { "test" }
		fn sight<'a>(&'a self, domain: &'a str) -> Pin<Box<dyn Future<Output = Result<Sighting, String>> + Send + 'a>> {
			Box::pin(async move {
				self.0.asked.fetch_add(1, Ordering::SeqCst);
				if *self.0.broken.lock().unwrap() { return Err("timed out".into()); }
				let records = self.0.records.lock().unwrap().get(domain).cloned().unwrap_or_default();
				Ok(Sighting { records, signed: false, zone: format!("{domain}."), servers: vec!["192.0.2.53".into()] })
			})
		}
	}

	#[derive(Default)]
	struct Sent(Mutex<Vec<(String, String, usize)>>);
	impl Notifier for Arc<Sent> {
		fn notify(&self, to: &str, domain: &str, events: &[Event]) { self.0.lock().unwrap().push((to.into(), domain.into(), events.len())); }
	}

	struct Rig {
		svc: Service,
		world: Arc<World>,
		clock: Arc<AtomicI64>,
		sent: Arc<Sent>,
		docs: Arc<FakeDocs>,
		dir: PathBuf,
	}
	struct SharedDocs(Arc<FakeDocs>);
	impl crate::check::Documents for SharedDocs {
		fn fetch<'a>(&'a self, host: &'a str, issuer: &'a str) -> Pin<Box<dyn Future<Output = Result<SupportDocument, String>> + Send + 'a>> { self.0.fetch(host, issuer) }
	}

	fn rig(name: &str) -> Rig {
		let dir = std::env::temp_dir().join(format!("attester-service-{name}-{}", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		let world = Arc::new(World::default());
		let docs = Arc::new(FakeDocs::default());
		let checker = Checker { locations: vec![Box::new(View(world.clone()))], chain: Box::new(FakeChain::default()), documents: Box::new(SharedDocs(docs.clone())) };
		let sent = Arc::new(Sent::default());
		let settings = Settings { hold_file: Some(dir.join("hold.json")), ..Settings::default() };
		let mut svc = Service::new(checker, Store::open(&dir).unwrap(), settings, Box::new(sent.clone()));
		let clock = Arc::new(AtomicI64::new(1_800_000_000));
		let c = clock.clone();
		svc.now = Box::new(move || c.load(Ordering::SeqCst));
		Rig { svc, world, clock, sent, docs, dir }
	}

	impl Rig {
		fn set(&self, domain: &str, records: &[&str]) { self.world.records.lock().unwrap().insert(domain.into(), records.iter().map(|s| s.to_string()).collect()); }
		fn advance(&self, secs: i64) { self.clock.fetch_add(secs, Ordering::SeqCst); }
		async fn ask(&self, domain: &str) -> Found { self.svc.txt(&format!("_browserid.{domain}.")).await }
		fn log(&self) -> Vec<Value> { self.svc.store.lock().unwrap().read_log(0, 100).unwrap().iter().map(|l| serde_json::from_str(l).unwrap()).collect() }
		fn asked(&self) -> usize { self.world.asked.load(Ordering::SeqCst) }
	}
	impl Drop for Rig {
		fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.dir); }
	}
	fn rec(r: &str) -> Found { Found::Records(vec![r.as_bytes().to_vec()]) }

	#[tokio::test]
	async fn a_first_query_checks_the_domain_and_signs_what_it_finds() {
		let r = rig("first");
		r.set("example.com", &[REC]);
		assert_eq!(r.ask("example.com").await, rec(REC));
		let log = r.log();
		assert_eq!(log.len(), 1);
		assert_eq!((log[0]["domain"].as_str(), log[0]["evidence"]["locations"][0]["servers"][0].as_str()), (Some("example.com"), Some("192.0.2.53")));
		// Later queries are answered from state, with no new check.
		assert_eq!(r.ask("example.com").await, rec(REC));
		assert_eq!(r.asked(), 1);
		assert_eq!(r.svc.status("example.com").answer, "signed");
	}

	#[tokio::test]
	async fn no_record_is_a_denial_remembered_for_a_while_and_never_logged() {
		let r = rig("none");
		assert_eq!(r.ask("example.org").await, Found::Denied);
		assert_eq!(r.ask("example.org").await, Found::Denied);
		assert_eq!((r.asked(), r.log().len()), (1, 0));
		// A record published later is found once the memory lapses.
		r.set("example.org", &[REC]);
		r.advance(301);
		assert_eq!(r.ask("example.org").await, rec(REC));
	}

	#[tokio::test]
	async fn names_that_are_not_issuer_records_are_denied_without_a_check() {
		let r = rig("names");
		for name in ["example.com.", "_browserid.com.", "_browserid.1.2.3.4.", "_other.example.com.", "_browserid.exa_mple.com."] {
			assert_eq!(r.svc.txt(name).await, Found::Denied, "{name}");
		}
		assert_eq!(r.asked(), 0);
	}

	#[tokio::test]
	async fn a_failed_check_is_unavailable_not_a_denial() {
		let r = rig("failed");
		*r.world.broken.lock().unwrap() = true;
		assert_eq!(r.ask("example.com").await, Found::Unavailable);
		// Not retried at once.
		assert_eq!(r.ask("example.com").await, Found::Unavailable);
		assert_eq!(r.asked(), 1);
		*r.world.broken.lock().unwrap() = false;
		r.set("example.com", &[REC]);
		r.advance(61);
		assert_eq!(r.ask("example.com").await, rec(REC));
	}

	#[tokio::test]
	async fn the_schedule_notices_changes_and_stale_state_stops_being_served() {
		let r = rig("schedule");
		r.set("example.com", &[REC]);
		r.docs.0.lock().unwrap().insert("example.com".into(), SupportDocument { contact: Some("ops@example.net".into()), ..Default::default() });
		assert_eq!(r.ask("example.com").await, rec(REC));
		assert_eq!(r.svc.recheck_due().await, 0);

		// The record disappears: denied at the next scheduled check, and the contact is told.
		r.set("example.com", &[]);
		r.advance(3600);
		assert_eq!(r.svc.recheck_due().await, 1);
		assert_eq!(r.ask("example.com").await, Found::Denied);
		assert_eq!(r.log()[1]["event"], "denied");
		assert_eq!(*r.sent.0.lock().unwrap(), vec![("ops@example.net".to_string(), "example.com".to_string(), 1)]);

		// Another key set appears: still denied, pending for 72 hours.
		r.set("example.com", &[REC2]);
		r.advance(3600);
		r.svc.recheck_due().await;
		assert_eq!(r.ask("example.com").await, Found::Denied);
		assert_eq!(r.svc.status("example.com").state.unwrap().pending.unwrap().keys, vec![KEY2.to_string()]);
		r.advance(72 * 3600);
		r.svc.recheck_due().await;
		assert_eq!(r.ask("example.com").await, rec(REC2));
		assert_eq!(r.sent.0.lock().unwrap().len(), 3);

		// Checks start failing: the last answer is served for a day, then nothing.
		*r.world.broken.lock().unwrap() = true;
		r.advance(3600);
		r.svc.recheck_due().await;
		assert_eq!(r.ask("example.com").await, rec(REC2));
		r.advance(23 * 3600 + 1);
		assert_eq!(r.ask("example.com").await, Found::Unavailable);
		assert_eq!(r.svc.status("example.com").answer, "unavailable");
		// And back when checks work again.
		*r.world.broken.lock().unwrap() = false;
		r.advance(61);
		assert_eq!(r.ask("example.com").await, rec(REC2));
	}

	#[tokio::test]
	async fn a_held_domain_is_signed_only_for_an_approved_key_set() {
		let r = rig("held");
		let hold = r.dir.join("hold.json");
		std::fs::write(&hold, r#"{"example.com": []}"#).unwrap();
		r.set("example.com", &[REC]);
		r.set("example.net", &[REC]);
		assert_eq!(r.ask("example.com").await, Found::Denied);
		assert_eq!(r.ask("example.net").await, rec(REC));
		assert_eq!(r.log()[0]["event"], "pending-change");

		std::fs::write(&hold, format!(r#"{{"example.com": [["{}"]]}}"#, REC.split("key=").nth(1).unwrap())).unwrap();
		r.advance(3600);
		r.svc.recheck_due().await;
		assert_eq!(r.ask("example.com").await, rec(REC));

		// A hold list that cannot be parsed holds everything new.
		std::fs::write(&hold, "{").unwrap();
		r.set("example.org", &[REC]);
		assert_eq!(r.ask("example.org").await, Found::Denied);
	}

	#[tokio::test]
	async fn state_survives_a_restart() {
		let r = rig("restart");
		r.set("example.com", &[REC]);
		r.ask("example.com").await;
		// The log has one writer, so the running attester's is refused to a
		// second; what it wrote is read from a copy.
		assert!(Store::open(&r.dir).is_err());
		let copy = r.dir.with_extension("copy");
		std::fs::create_dir_all(&copy).unwrap();
		for f in ["log.jsonl", "state.json"] { std::fs::copy(r.dir.join(f), copy.join(f)).unwrap(); }
		let store = Store::open(&copy).unwrap();
		let a = store.get("example.com").unwrap().domain.attested.clone().unwrap();
		assert_eq!((a.record.as_str(), a.since), (REC, 1_800_000_000));
		std::fs::remove_dir_all(&copy).unwrap();
		let _ = (DeniedWhy::Removed, Why::First);
	}
}
