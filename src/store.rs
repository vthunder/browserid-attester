//! What the attester keeps on disk: the state of every domain it has signed
//! for, and the public append-only log.
//!
//! The log is one JSON object per line. Each entry names the SHA-256 of the
//! line before it, so a copy of the log can be checked against a later copy
//! and against a signed head. An entry is written before the state it
//! describes takes effect: after a crash the log may run ahead of the state
//! by one check, never behind it.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::policy::{Domain, Event};
use crate::zone::ZoneKey;

/// The ML-DSA context string of a log-head signature.
pub const HEAD_CONTEXT: &[u8] = b"browserid-attester-log-head-v1";
const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// One line of the log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
	/// Position in the log, from 0.
	pub seq: u64,
	/// SHA-256 (hex) of the previous line; all zeros for the first.
	pub prev: String,
	/// UNIX seconds.
	pub time: i64,
	pub domain: String,
	#[serde(flatten)]
	pub event: Event,
	/// What the check saw: per network location, the servers asked and
	/// their answers; and how the DNSSEC question was settled.
	pub evidence: serde_json::Value,
}

/// A signed statement of the log's length and last line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Head {
	/// How many entries the log has.
	pub size: u64,
	/// SHA-256 (hex) of the last line; all zeros for an empty log.
	pub hash: String,
	pub time: i64,
	/// ML-DSA-44 signature (hex) by the attester key, with context
	/// [`HEAD_CONTEXT`], over [`Head::signed_bytes`].
	pub signature: String,
}

impl Head {
	pub fn signed_bytes(size: u64, hash: &str, time: i64) -> Vec<u8> { format!("{size}\n{hash}\n{time}\n").into_bytes() }
}

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

/// A domain's state, and when a check last succeeded for it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Kept {
	#[serde(flatten)]
	pub domain: Domain,
	pub checked: i64,
}

pub struct Store {
	dir: PathBuf,
	log: File,
	size: u64,
	last_hash: String,
	domains: BTreeMap<String, Kept>,
}

impl Store {
	/// Opens the data directory, creating it if needed, and checks the
	/// whole log's chain.
	pub fn open(dir: &Path) -> std::io::Result<Store> {
		std::fs::create_dir_all(dir)?;
		let bad = |m: String| std::io::Error::new(std::io::ErrorKind::InvalidData, m);
		let log_path = dir.join("log.jsonl");
		let (mut size, mut last_hash) = (0u64, ZERO_HASH.to_string());
		if log_path.exists() {
			for line in BufReader::new(File::open(&log_path)?).lines() {
				let line = line?;
				let e: Entry = serde_json::from_str(&line).map_err(|e| bad(format!("log line {size}: {e}")))?;
				if e.seq != size || e.prev != last_hash {
					return Err(bad(format!("log line {size} does not follow the line before it")));
				}
				last_hash = hex(&Sha256::digest(line.as_bytes()));
				size += 1;
			}
		}
		let log = OpenOptions::new().create(true).append(true).open(&log_path)?;
		// One writer: a second process appending would fork the chain.
		if log.try_lock().is_err() {
			return Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "the log is in use by another attester process"));
		}
		let state_path = dir.join("state.json");
		let domains = if state_path.exists() {
			serde_json::from_slice(&std::fs::read(&state_path)?).map_err(|e| bad(format!("state.json: {e}")))?
		} else {
			BTreeMap::new()
		};
		Ok(Store { dir: dir.to_path_buf(), log, size, last_hash, domains })
	}

	pub fn get(&self, domain: &str) -> Option<&Kept> { self.domains.get(domain) }

	/// Every domain with state, for the periodic re-check.
	pub fn domains(&self) -> impl Iterator<Item = (&String, &Kept)> { self.domains.iter() }

	/// Records the outcome of a check: the log entries first, then the state.
	pub fn commit(&mut self, domain: &str, kept: Kept, events: &[Event], evidence: &serde_json::Value, now: i64) -> std::io::Result<()> {
		for event in events {
			let entry = Entry { seq: self.size, prev: self.last_hash.clone(), time: now, domain: domain.to_string(), event: event.clone(), evidence: evidence.clone() };
			let line = serde_json::to_string(&entry).expect("an entry serializes");
			self.log.write_all(format!("{line}\n").as_bytes())?;
			self.last_hash = hex(&Sha256::digest(line.as_bytes()));
			self.size += 1;
		}
		if !events.is_empty() { self.log.sync_data()?; }
		let changed = self.domains.get(domain).map(|k| &k.domain) != Some(&kept.domain);
		if kept.domain.is_empty() {
			self.domains.remove(domain);
		} else {
			self.domains.insert(domain.to_string(), kept);
		}
		// A check that changed nothing only moves `checked`; that is kept in
		// memory and written with the next real change or by `flush`.
		if changed || !events.is_empty() { self.flush()?; }
		Ok(())
	}

	/// Removes everything remembered for `domain`, with a log entry naming
	/// the key set it was last signed for. An operator's act: the next
	/// record seen for the domain is a first record. `None` if nothing was
	/// remembered.
	pub fn forget(&mut self, domain: &str, now: i64) -> std::io::Result<Option<Domain>> {
		let Some(kept) = self.domains.get(domain).cloned() else { return Ok(None) };
		let d = kept.domain;
		let keys = d.attested.as_ref().or(d.previous.as_ref().map(|p| &p.attested)).map(|a| a.keys.clone()).unwrap_or_default();
		self.commit(domain, Kept::default(), &[Event::Forgotten { keys }], &serde_json::json!({"operator": true}), now)?;
		Ok(Some(d))
	}

	/// Writes the state file, replacing it whole.
	pub fn flush(&self) -> std::io::Result<()> {
		let tmp = self.dir.join("state.json.tmp");
		let mut f = File::create(&tmp)?;
		f.write_all(&serde_json::to_vec(&self.domains).expect("state serializes"))?;
		f.sync_all()?;
		std::fs::rename(tmp, self.dir.join("state.json"))
	}

	/// The log's current head, signed.
	pub fn head(&self, key: &ZoneKey, now: i64) -> Head {
		let signature = hex(&key.sign_other(HEAD_CONTEXT, &Head::signed_bytes(self.size, &self.last_hash, now)));
		Head { size: self.size, hash: self.last_hash.clone(), time: now, signature }
	}

	/// Up to `limit` raw log lines starting at entry `from`.
	pub fn read_log(&self, from: u64, limit: usize) -> std::io::Result<Vec<String>> {
		let f = File::open(self.dir.join("log.jsonl"))?;
		BufReader::new(f).lines().skip(from as usize).take(limit).collect()
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::policy::{Attested, DeniedWhy, Why};
	use ml_dsa::MlDsa44;

	fn tmp(name: &str) -> PathBuf {
		let d = std::env::temp_dir().join(format!("attester-store-{name}-{}", std::process::id()));
		let _ = std::fs::remove_dir_all(&d);
		d
	}

	fn kept(record: &str, checked: i64) -> Kept {
		let attested = Attested { record: record.into(), keys: vec!["sha256:x".into()], known_keys: vec![], contact: None, since: 1, signed: false };
		Kept { domain: Domain { attested: Some(attested), previous: None, pending: None }, checked }
	}

	fn signed(record: &str) -> Event {
		Event::Signed { record: record.into(), keys: vec!["sha256:x".into()], signed_zone: false, why: Why::First }
	}

	#[test]
	fn state_and_log_survive_a_restart_and_the_chain_is_checked() {
		let dir = tmp("restart");
		let evidence = serde_json::json!({"locations": [{"name": "local", "answers": ["r1"]}]});
		let head = {
			let mut s = Store::open(&dir).unwrap();
			s.commit("example.com", kept("r1", 10), &[signed("r1")], &evidence, 10).unwrap();
			s.commit("example.org", kept("r2", 11), &[signed("r2")], &evidence, 11).unwrap();
			s.commit("example.com", Kept::default(), &[Event::Denied { why: DeniedWhy::Removed }], &evidence, 12).unwrap();
			(s.size, s.last_hash.clone())
		};
		let s = Store::open(&dir).unwrap();
		assert_eq!((s.size, s.last_hash.clone()), head);
		assert_eq!(s.size, 3);
		assert!(s.get("example.com").is_none());
		assert_eq!(s.get("example.org").unwrap(), &kept("r2", 11));

		let lines = s.read_log(0, 10).unwrap();
		let entries: Vec<Entry> = lines.iter().map(|l| serde_json::from_str(l).unwrap()).collect();
		assert_eq!(entries[0].prev, ZERO_HASH);
		assert_eq!(entries[1].prev, hex(&Sha256::digest(lines[0].as_bytes())));
		assert_eq!((entries[2].seq, entries[2].domain.as_str()), (2, "example.com"));
		assert_eq!(entries[2].event, Event::Denied { why: DeniedWhy::Removed });
		assert_eq!(s.read_log(2, 10).unwrap().len(), 1);

		// A log with a line changed or removed does not open.
		let path = dir.join("log.jsonl");
		let text = std::fs::read_to_string(&path).unwrap();
		std::fs::write(&path, text.replacen("example.org", "example.net", 1)).unwrap();
		assert!(Store::open(&dir).is_err());
		std::fs::write(&path, text.lines().skip(1).map(|l| format!("{l}\n")).collect::<String>()).unwrap();
		assert!(Store::open(&dir).is_err());
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn forgetting_a_domain_is_logged_and_leaves_nothing() {
		use crate::policy::{step, Pending, Previous, Rules, Seen};
		use crate::record::Record;
		let dir = tmp("forget");
		let mut s = Store::open(&dir).unwrap();
		// A second writer is refused while this one holds the log.
		assert!(Store::open(&dir).is_err());
		assert_eq!(s.forget("example.com", 5).unwrap(), None);
		assert_eq!(s.size, 0);

		// Denied for a key change: the old key set is remembered, the new one waits.
		let old = kept("r1", 10).domain.attested.unwrap();
		let held = Domain {
			attested: None,
			previous: Some(Previous { attested: old, until: 20 }),
			pending: Some(Pending { record: "r2".into(), keys: vec!["sha256:y".into()], first_seen: 20, held: false }),
		};
		s.commit("example.com", Kept { domain: held.clone(), checked: 20 }, &[Event::Denied { why: DeniedWhy::KeyChange }], &serde_json::Value::Null, 20).unwrap();
		assert_eq!(s.forget("example.com", 30).unwrap(), Some(held));
		assert!(s.get("example.com").is_none());
		drop(s);

		let s = Store::open(&dir).unwrap();
		assert!(s.get("example.com").is_none());
		let last: Entry = serde_json::from_str(&s.read_log(1, 1).unwrap()[0]).unwrap();
		assert_eq!(last.event, Event::Forgotten { keys: vec!["sha256:x".into()] });
		assert!(s.read_log(1, 1).unwrap()[0].contains(r#""event":"forgotten""#));

		// With nothing remembered, the new key set is signed at once.
		let text = "v=browserid2; key=sha256:oDwfelOWW86jkWrTqzTfT4CGX7oPlE4Iq5NGvKEhu2g";
		let seen = Seen::Record { text: text.into(), record: Record::parse(text).unwrap(), signed: false, known_keys: vec![], contact: None, statement: None };
		let next = step("example.com", Domain::default(), seen, 40, &Rules::default(), None);
		assert!(matches!(next.events[..], [Event::Signed { why: Why::First, .. }]));
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn a_check_that_changes_nothing_writes_nothing_to_the_log() {
		let dir = tmp("quiet");
		let mut s = Store::open(&dir).unwrap();
		s.commit("example.com", kept("r1", 10), &[signed("r1")], &serde_json::Value::Null, 10).unwrap();
		s.commit("example.com", kept("r1", 99), &[], &serde_json::Value::Null, 99).unwrap();
		assert_eq!(s.size, 1);
		assert_eq!(s.get("example.com").unwrap().checked, 99);
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn the_head_is_signed_under_its_own_context() {
		use ml_dsa::signature::Verifier;
		let dir = tmp("head");
		let mut s = Store::open(&dir).unwrap();
		let key = ZoneKey::from_seed(&[7u8; 32]);
		assert_eq!(s.head(&key, 5).hash, ZERO_HASH);
		s.commit("example.com", kept("r1", 10), &[signed("r1")], &serde_json::Value::Null, 10).unwrap();
		let head = s.head(&key, 20);
		assert_eq!((head.size, head.time), (1, 20));

		let enc = <&ml_dsa::EncodedVerifyingKey<MlDsa44>>::try_from(key.public_key()).unwrap();
		let vk = ml_dsa::VerifyingKey::<MlDsa44>::decode(enc);
		let sig_bytes: Vec<u8> = (0..head.signature.len() / 2).map(|i| u8::from_str_radix(&head.signature[2 * i..2 * i + 2], 16).unwrap()).collect();
		let sig = ml_dsa::Signature::<MlDsa44>::try_from(&sig_bytes[..]).unwrap();
		let msg = Head::signed_bytes(head.size, &head.hash, head.time);
		assert!(vk.verify_with_context(&msg, HEAD_CONTEXT, &sig));
		// Not valid with the empty context DNSSEC uses.
		assert!(vk.verify(&msg, &sig).is_err());
		std::fs::remove_dir_all(&dir).unwrap();
	}
}
