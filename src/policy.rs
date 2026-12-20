//! What the attester signs for a domain, given what it last signed and what
//! it now sees (protocol v2 §3.4, rules 3 and 4). Pure: no clock, no I/O.
//!
//! - A first record is signed at once.
//! - A record with the same key set as the last signed one is signed at
//!   once, whatever else in it changed.
//! - A changed key set is signed at once if a key of the previous set
//!   signed a key statement for it. Otherwise the domain is denied for
//!   [`Rules::change_delay`], then the new record is signed. Seeing the
//!   previous key set again cancels the change.
//! - A record that disappears is denied at once. The previous key set is
//!   remembered for [`Rules::memory`]; a different one appearing within
//!   that time is a changed key set.
//! - A held domain is signed only for a key set an operator has approved.

use serde::{Deserialize, Serialize};

use crate::record::{verify_key_statement, IssuerKey, Record};

/// The rules' durations, in seconds.
#[derive(Debug, Clone, Copy)]
pub struct Rules {
	/// How long a key change with no statement is denied (72 hours).
	pub change_delay: i64,
	/// How long a vanished record's key set is remembered (30 days).
	pub memory: i64,
}

impl Default for Rules {
	fn default() -> Self { Rules { change_delay: 72 * 3600, memory: 30 * 86400 } }
}

/// A record the attester signs, or last signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attested {
	/// The TXT record, verbatim.
	pub record: String,
	/// Its key hashes.
	pub keys: Vec<String>,
	/// The issuer's typed keys, from its support document, that the record
	/// vouches for. A key statement must be signed by one of these.
	pub known_keys: Vec<String>,
	/// Where notices go: `contact` from that support document.
	pub contact: Option<String>,
	/// When this key set was first signed.
	pub since: i64,
	/// Whether the domain was DNSSEC-signed when last checked.
	pub signed: bool,
}

/// A key set that replaced a signed one without a statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
	pub record: String,
	pub keys: Vec<String>,
	pub first_seen: i64,
	/// The domain is on the hold list and this key set is not approved:
	/// it waits for an operator, not for the clock.
	pub held: bool,
}

/// The last signed record of a domain that is now denied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Previous {
	pub attested: Attested,
	/// When the attester stopped signing it.
	pub until: i64,
}

/// Everything the attester remembers about one domain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Domain {
	/// The record being signed. `None`: the domain is denied.
	pub attested: Option<Attested>,
	pub previous: Option<Previous>,
	pub pending: Option<Pending>,
}

impl Domain {
	/// Whether there is anything worth keeping.
	pub fn is_empty(&self) -> bool { self.attested.is_none() && self.previous.is_none() && self.pending.is_none() }
}

/// What a check found at the domain's authoritative servers.
#[derive(Debug, Clone)]
pub enum Seen {
	/// One `v=browserid2` record.
	Record {
		text: String,
		record: Record,
		signed: bool,
		/// The support document's keys that the record vouches for.
		known_keys: Vec<IssuerKey>,
		contact: Option<String>,
		/// The support document's `key-statement`.
		statement: Option<String>,
	},
	/// No record.
	Absent,
}

/// Why a record is being signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Why {
	/// No key set was remembered for the domain.
	First,
	/// Same key set as before; the record's text changed.
	SameKeys,
	/// The previous key set came back.
	Restored,
	/// A previous key signed a statement for the new set.
	KeyStatement,
	/// The change delay ran out.
	DelayElapsed,
	/// An operator approved the key set of a held domain.
	Approved,
}

/// Something that goes in the public log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "kebab-case", rename_all_fields = "kebab-case")]
pub enum Event {
	/// A record is now signed.
	Signed { record: String, keys: Vec<String>, signed_zone: bool, why: Why },
	/// A previously signed domain is now denied.
	Denied { why: DeniedWhy },
	/// A changed key set was seen; it will be signed at `effective`.
	PendingChange { record: String, keys: Vec<String>, effective: Option<i64> },
	/// A pending change went away.
	ChangeCancelled,
	/// An operator removed everything remembered for the domain: `keys` is
	/// the key set it was last signed for. The next record seen is a first
	/// record.
	Forgotten { keys: Vec<String> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeniedWhy {
	/// The record disappeared.
	Removed,
	/// The key set changed without a key statement.
	KeyChange,
	/// The domain is held and the key set is not approved.
	Held,
}

/// The outcome of one check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
	pub domain: Domain,
	pub events: Vec<Event>,
	/// Where to send a notice about `events`: the contact of the record
	/// that was signed before this check.
	pub notify: Option<String>,
}

/// Applies one check's result.
///
/// `approved`: `None` for an ordinary domain. For a held domain, the key
/// sets an operator has approved (possibly none).
pub fn step(issuer: &str, mut d: Domain, seen: Seen, now: i64, rules: &Rules, approved: Option<&[Vec<String>]>) -> Step {
	let mut events = Vec::new();
	if d.previous.as_ref().is_some_and(|p| d.pending.is_none() && now >= p.until + rules.memory) {
		d.previous = None;
	}
	// The record a change is measured against, and whose contact hears of it.
	let reference: Option<Attested> = d.attested.clone().or_else(|| d.previous.as_ref().map(|p| p.attested.clone()));
	let notify = reference.as_ref().and_then(|a| a.contact.clone());

	let (text, record, signed_zone, known_keys, contact, statement) = match seen {
		Seen::Absent => {
			if let Some(a) = d.attested.take() {
				events.push(Event::Denied { why: DeniedWhy::Removed });
				d.previous = Some(Previous { attested: a, until: now });
			}
			if d.pending.take().is_some() { events.push(Event::ChangeCancelled); }
			let notify = if events.is_empty() { None } else { notify };
			return Step { domain: d, events, notify };
		},
		Seen::Record { text, record, signed, known_keys, contact, statement } => (text, record, signed, known_keys, contact, statement),
	};
	let known: Vec<String> = known_keys.iter().filter(|k| record.keys.contains(&k.hash())).map(|k| k.typed().to_string()).collect();
	let sign = |d: &mut Domain, events: &mut Vec<Event>, since: i64, why: Option<Why>, carry: Option<&Attested>| {
		// A support document that could not be read loses nothing already known.
		let (known_keys, contact) = match carry {
			Some(c) if known.is_empty() => (c.known_keys.clone(), contact.clone().or_else(|| c.contact.clone())),
			Some(c) => (known.clone(), contact.clone().or_else(|| c.contact.clone())),
			None => (known.clone(), contact.clone()),
		};
		if let Some(why) = why {
			events.push(Event::Signed { record: text.clone(), keys: record.keys.clone(), signed_zone, why });
		}
		d.attested = Some(Attested { record: text.clone(), keys: record.keys.clone(), known_keys, contact, since, signed: signed_zone });
		d.previous = None;
		d.pending = None;
	};
	let deny = |d: &mut Domain, events: &mut Vec<Event>, why: DeniedWhy| {
		if let Some(a) = d.attested.take() {
			events.push(Event::Denied { why });
			d.previous = Some(Previous { attested: a, until: now });
		}
	};

	let is_approved = approved.map(|sets| sets.iter().any(|s| record.same_keys(s)));
	if is_approved == Some(false) {
		deny(&mut d, &mut events, DeniedWhy::Held);
		if !d.pending.as_ref().is_some_and(|p| p.held && record.same_keys(&p.keys)) {
			events.push(Event::PendingChange { record: text.clone(), keys: record.keys.clone(), effective: None });
			d.pending = Some(Pending { record: text, keys: record.keys, first_seen: now, held: true });
		}
		let notify = if events.is_empty() { None } else { notify };
		return Step { domain: d, events, notify };
	}

	match &reference {
		None => {
			let why = if is_approved == Some(true) { Why::Approved } else { Why::First };
			sign(&mut d, &mut events, now, Some(why), None);
		},
		Some(prev) if record.same_keys(&prev.keys) => {
			if d.pending.is_some() { events.push(Event::ChangeCancelled); }
			let why = if d.attested.is_none() {
				Some(Why::Restored)
			} else if prev.record != text || prev.signed != signed_zone {
				Some(Why::SameKeys)
			} else {
				None
			};
			sign(&mut d, &mut events, prev.since, why, Some(prev));
		},
		Some(prev) => {
			// The keys a statement may be signed by: those the previous record
			// vouched for. A typed key is one of them if its hash is in that
			// record, whether it was read then or is served now. (The support
			// document may have been unreadable when the record was first
			// signed; the hash is what DNS vouched for.)
			let mut previous_keys: Vec<IssuerKey> = prev.known_keys.iter().filter_map(|k| IssuerKey::parse(k)).collect();
			for k in &known_keys {
				if prev.keys.contains(&k.hash()) && !previous_keys.iter().any(|p| p.typed() == k.typed()) {
					previous_keys.push(k.clone());
				}
			}
			let stated = statement
				.as_deref()
				.is_some_and(|s| verify_key_statement(s, issuer, &previous_keys, &record, prev.since, now).is_ok());
			let waited = d.pending.as_ref().filter(|p| !p.held && record.same_keys(&p.keys)).map(|p| p.first_seen);
			if is_approved == Some(true) {
				sign(&mut d, &mut events, now, Some(Why::Approved), None);
			} else if stated {
				sign(&mut d, &mut events, now, Some(Why::KeyStatement), None);
			} else if waited.is_some_and(|t| now >= t + rules.change_delay) {
				sign(&mut d, &mut events, now, Some(Why::DelayElapsed), None);
			} else if let Some(first_seen) = waited {
				// Still waiting. Keep the newest text of the pending record.
				d.pending = Some(Pending { record: text, keys: record.keys, first_seen, held: false });
			} else {
				deny(&mut d, &mut events, DeniedWhy::KeyChange);
				events.push(Event::PendingChange { record: text.clone(), keys: record.keys.clone(), effective: Some(now + rules.change_delay) });
				d.pending = Some(Pending { record: text, keys: record.keys, first_seen: now, held: false });
			}
		},
	}
	let notify = if events.is_empty() { None } else { notify };
	Step { domain: d, events, notify }
}

#[cfg(test)]
mod tests {
	use super::*;

	const H: i64 = 3600;
	const DAY: i64 = 86400;

	#[derive(Deserialize)]
	struct Fixture {
		issuer: String,
		old_key: String,
		new_key: String,
		old_record: String,
		new_record: String,
		statement: String,
		statement_iat: i64,
	}

	fn fixture() -> Fixture { serde_json::from_str(include_str!("../tests/fixtures/key-statement.json")).unwrap() }

	fn hash(n: u8) -> String {
		use base64::Engine;
		format!("sha256:{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([n; 32]))
	}
	fn text(keys: &[u8]) -> String {
		format!("v=browserid2{}", keys.iter().map(|k| format!("; key={}", hash(*k))).collect::<String>())
	}
	fn seen_text(t: &str) -> Seen {
		Seen::Record { text: t.to_string(), record: Record::parse(t).unwrap(), signed: false, known_keys: vec![], contact: None, statement: None }
	}
	fn seen(keys: &[u8]) -> Seen { seen_text(&text(keys)) }
	fn run(d: Domain, s: Seen, now: i64) -> Step { step("example.com", d, s, now, &Rules::default(), None) }
	fn signed_why(s: &Step) -> Option<Why> {
		s.events.iter().find_map(|e| if let Event::Signed { why, .. } = e { Some(*why) } else { None })
	}

	#[test]
	fn a_first_record_is_signed_at_once() {
		let s = run(Domain::default(), seen(&[1]), 100);
		assert_eq!(signed_why(&s), Some(Why::First));
		let a = s.domain.attested.unwrap();
		assert_eq!((a.record, a.since), (text(&[1]), 100));
		assert_eq!(s.notify, None);
		// Nothing to say about a name that never had a record.
		let s = run(Domain::default(), Seen::Absent, 100);
		assert!(s.events.is_empty() && s.domain.is_empty());
	}

	#[test]
	fn the_same_record_again_changes_nothing() {
		let d = run(Domain::default(), seen(&[1]), 100).domain;
		let s = run(d.clone(), seen(&[1]), 200);
		assert!(s.events.is_empty());
		assert_eq!(s.domain, d);
	}

	#[test]
	fn the_same_keys_in_a_changed_record_are_signed_at_once() {
		let d = run(Domain::default(), seen(&[1, 2]), 100).domain;
		let t = format!("{}; host=idp.example.net", text(&[2, 1]));
		let s = run(d, seen_text(&t), 200);
		assert_eq!(signed_why(&s), Some(Why::SameKeys));
		let a = s.domain.attested.unwrap();
		assert_eq!((a.record, a.since), (t, 100));
	}

	#[test]
	fn a_changed_key_set_is_denied_for_the_delay_then_signed() {
		let d = run(Domain::default(), seen(&[1]), 0).domain;
		let s = run(d, seen(&[2]), 1000);
		assert_eq!(s.events, vec![
			Event::Denied { why: DeniedWhy::KeyChange },
			Event::PendingChange { record: text(&[2]), keys: vec![hash(2)], effective: Some(1000 + 72 * H) },
		]);
		assert!(s.domain.attested.is_none());
		// One second early: still denied, and nothing new to log.
		let s = run(s.domain, seen(&[2]), 1000 + 72 * H - 1);
		assert!(s.events.is_empty() && s.domain.attested.is_none());
		let s = run(s.domain, seen(&[2]), 1000 + 72 * H);
		assert_eq!(signed_why(&s), Some(Why::DelayElapsed));
		let a = s.domain.attested.clone().unwrap();
		assert_eq!((a.keys, a.since), (vec![hash(2)], 1000 + 72 * H));
		assert!(s.domain.previous.is_none() && s.domain.pending.is_none());
	}

	#[test]
	fn adding_a_key_is_a_changed_key_set() {
		let d = run(Domain::default(), seen(&[1]), 0).domain;
		let s = run(d, seen(&[1, 2]), 10);
		assert!(s.domain.attested.is_none() && s.domain.pending.is_some());
	}

	#[test]
	fn restoring_the_previous_keys_cancels_the_change() {
		let d = run(Domain::default(), seen(&[1]), 0).domain;
		let d = run(d, seen(&[2]), 1000).domain;
		let s = run(d, seen(&[1]), 2000);
		assert_eq!(s.events[0], Event::ChangeCancelled);
		assert_eq!(signed_why(&s), Some(Why::Restored));
		let a = s.domain.attested.clone().unwrap();
		assert_eq!((a.keys, a.since), (vec![hash(1)], 0));
		assert!(s.domain.pending.is_none() && s.domain.previous.is_none());
	}

	#[test]
	fn a_second_change_restarts_the_delay() {
		let d = run(Domain::default(), seen(&[1]), 0).domain;
		let d = run(d, seen(&[2]), 1000).domain;
		let s = run(d, seen(&[3]), 1000 + 71 * H);
		assert_eq!(s.events, vec![Event::PendingChange { record: text(&[3]), keys: vec![hash(3)], effective: Some(1000 + 143 * H) }]);
		let s = run(s.domain, seen(&[3]), 1000 + 73 * H);
		assert!(s.domain.attested.is_none());
		// The first pending set gets no credit for its earlier wait.
		let s = run(s.domain, seen(&[2]), 1000 + 74 * H);
		assert!(s.domain.attested.is_none());
		assert_eq!(s.domain.pending.unwrap().first_seen, 1000 + 74 * H);
	}

	#[test]
	fn a_vanished_record_is_denied_at_once_and_remembered() {
		let mut d = run(Domain::default(), seen(&[1]), 0).domain;
		d.attested.as_mut().unwrap().contact = Some("ops@example.net".into());
		let s = run(d, Seen::Absent, 500);
		assert_eq!(s.events, vec![Event::Denied { why: DeniedWhy::Removed }]);
		assert_eq!(s.notify.as_deref(), Some("ops@example.net"));
		assert!(s.domain.attested.is_none());
		let gone = s.domain;

		// The same keys coming back are signed at once.
		let s = run(gone.clone(), seen(&[1]), 500 + 29 * DAY);
		assert_eq!(signed_why(&s), Some(Why::Restored));
		// Other keys within the memory are a changed key set...
		let s = run(gone.clone(), seen(&[2]), 500 + 29 * DAY);
		assert!(s.domain.attested.is_none());
		assert_eq!(s.events, vec![Event::PendingChange { record: text(&[2]), keys: vec![hash(2)], effective: Some(500 + 29 * DAY + 72 * H) }]);
		assert_eq!(s.notify.as_deref(), Some("ops@example.net"));
		// ...which still completes after the memory would have run out.
		let s = run(s.domain, seen(&[2]), 500 + 33 * DAY);
		assert_eq!(signed_why(&s), Some(Why::DelayElapsed));
		// After the memory, any keys are a first record.
		let s = run(gone, seen(&[2]), 500 + 30 * DAY);
		assert_eq!(signed_why(&s), Some(Why::First));
	}

	#[test]
	fn a_pending_change_that_vanishes_is_dropped() {
		let d = run(Domain::default(), seen(&[1]), 0).domain;
		let d = run(d, seen(&[2]), 1000).domain;
		let s = run(d, Seen::Absent, 2000);
		assert_eq!(s.events, vec![Event::ChangeCancelled]);
		assert!(s.domain.attested.is_none() && s.domain.pending.is_none());
		// The old keys are still what a return is measured against.
		assert_eq!(s.domain.previous.unwrap().attested.keys, vec![hash(1)]);
	}

	#[test]
	fn a_key_statement_from_a_previous_key_is_accepted_at_once() {
		let f = fixture();
		let old = IssuerKey::parse(&f.old_key).unwrap();
		let new = IssuerKey::parse(&f.new_key).unwrap();
		let t = f.statement_iat;
		let first = Seen::Record {
			text: f.old_record.clone(), record: Record::parse(&f.old_record).unwrap(), signed: true,
			known_keys: vec![old.clone()], contact: Some("ops@example.net".into()), statement: None,
		};
		let d = step(&f.issuer, Domain::default(), first, t - 1000, &Rules::default(), None).domain;
		assert_eq!(d.attested.as_ref().unwrap().known_keys, vec![f.old_key.clone()]);

		let change = |statement: Option<String>| Seen::Record {
			text: f.new_record.clone(), record: Record::parse(&f.new_record).unwrap(), signed: true,
			known_keys: vec![old.clone(), new.clone()], contact: None, statement,
		};
		let s = step(&f.issuer, d.clone(), change(Some(f.statement.clone())), t + 5, &Rules::default(), None);
		assert_eq!(signed_why(&s), Some(Why::KeyStatement));
		assert_eq!(s.notify.as_deref(), Some("ops@example.net"));
		let a = s.domain.attested.unwrap();
		assert_eq!((a.since, a.known_keys.len()), (t + 5, 2));

		// Without it, or with one that does not verify: the delay.
		for st in [None, Some("a.b.c".to_string())] {
			let s = step(&f.issuer, d.clone(), change(st), t + 5, &Rules::default(), None);
			assert!(s.domain.attested.is_none() && s.domain.pending.is_some());
		}
		// The previous record was signed when the support document could not
		// be read, so no typed key was stored. The old key is served now and
		// its hash is in the previous record: the statement still counts.
		let mut unread = d.clone();
		unread.attested.as_mut().unwrap().known_keys.clear();
		let s = step(&f.issuer, unread.clone(), change(Some(f.statement.clone())), t + 5, &Rules::default(), None);
		assert!(matches!(s.events[..], [Event::Signed { why: Why::KeyStatement, .. }]), "{:?}", s.events);
		// Not when the document serves only the new key: nothing ties the
		// signer to the previous record.
		let only_new = Seen::Record {
			text: f.new_record.clone(), record: Record::parse(&f.new_record).unwrap(), signed: false,
			known_keys: vec![new.clone()], contact: None, statement: Some(f.statement.clone()),
		};
		let s = step(&f.issuer, unread, only_new, t + 5, &Rules::default(), None);
		assert!(matches!(s.events[..], [Event::Denied { why: DeniedWhy::KeyChange }, Event::PendingChange { .. }]), "{:?}", s.events);

		// A statement older than the key set it would replace is a replay.
		let mut later = d.clone();
		later.attested.as_mut().unwrap().since = t + 1;
		let s = step(&f.issuer, later, change(Some(f.statement.clone())), t + 5, &Rules::default(), None);
		assert!(s.domain.attested.is_none());
		// A statement for another issuer's domain.
		let s = step("other.example", d, change(Some(f.statement)), t + 5, &Rules::default(), None);
		assert!(s.domain.attested.is_none());
	}

	#[test]
	fn an_unreadable_support_document_keeps_what_was_known() {
		let f = fixture();
		let old = IssuerKey::parse(&f.old_key).unwrap();
		let with_doc = Seen::Record {
			text: f.old_record.clone(), record: Record::parse(&f.old_record).unwrap(), signed: false,
			known_keys: vec![old, IssuerKey::parse(&f.new_key).unwrap()], contact: Some("ops@example.net".into()), statement: None,
		};
		let d = step(&f.issuer, Domain::default(), with_doc, 0, &Rules::default(), None).domain;
		// Only the key the record vouches for is kept.
		assert_eq!(d.attested.as_ref().unwrap().known_keys, vec![f.old_key.clone()]);
		let s = step(&f.issuer, d.clone(), seen_text(&f.old_record), 10, &Rules::default(), None);
		assert!(s.events.is_empty());
		assert_eq!(s.domain, d);
	}

	#[test]
	fn a_held_domain_is_signed_only_for_an_approved_key_set() {
		let rules = Rules::default();
		let held = |d: Domain, s: Seen, now: i64, approved: &[Vec<String>]| step("example.com", d, s, now, &rules, Some(approved));
		let s = held(Domain::default(), seen(&[1]), 0, &[]);
		assert_eq!(s.events, vec![Event::PendingChange { record: text(&[1]), keys: vec![hash(1)], effective: None }]);
		assert!(s.domain.attested.is_none());
		// No amount of waiting signs it, and it is logged once.
		let s = held(s.domain, seen(&[1]), 100 * DAY, &[]);
		assert!(s.events.is_empty() && s.domain.attested.is_none());
		// Approval does.
		let s = held(s.domain, seen(&[1]), 100 * DAY + 1, &[vec![hash(1)]]);
		assert_eq!(signed_why(&s), Some(Why::Approved));
		// A change to an unapproved set is denied, however long it waits.
		let s = held(s.domain, seen(&[2]), 101 * DAY, &[vec![hash(1)]]);
		assert_eq!(s.events[0], Event::Denied { why: DeniedWhy::Held });
		let s = held(s.domain, seen(&[2]), 200 * DAY, &[vec![hash(1)]]);
		assert!(s.domain.attested.is_none());
		// An approved change needs neither statement nor delay.
		let s = held(s.domain, seen(&[2]), 200 * DAY + 1, &[vec![hash(1)], vec![hash(2)]]);
		assert_eq!(signed_why(&s), Some(Why::Approved));
	}

	#[test]
	fn a_domain_seen_as_signed_is_logged_when_that_changes() {
		let d = run(Domain::default(), seen(&[1]), 0).domain;
		let now_signed = Seen::Record { text: text(&[1]), record: Record::parse(&text(&[1])).unwrap(), signed: true, known_keys: vec![], contact: None, statement: None };
		let s = run(d, now_signed, 10);
		assert_eq!(s.events, vec![Event::Signed { record: text(&[1]), keys: vec![hash(1)], signed_zone: true, why: Why::SameKeys }]);
	}
}
