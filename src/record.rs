//! The pieces of BrowserID protocol v2 the attester has to understand: the
//! `_browserid` record (§3), typed issuer keys and their hashes (§2), and
//! key statements (§3.5).
//!
//! This repeats rules that live in browserid-core, so that the attester has
//! no dependency on the software it vouches for. `tests/fixtures` holds
//! objects made by browserid-core; the tests here check both agree.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ml_dsa::signature::Verifier;
use ml_dsa::MlDsa44;
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// The most `key` fields a record may carry.
pub const MAX_RECORD_KEYS: usize = 4;
/// How far in the future a statement's `iat` may be.
pub const CLOCK_SKEW: i64 = 300;
const MLDSA44_KEY_LEN: usize = 1312;
const MLDSA44_SIG_LEN: usize = 2420;
const TYP_KEY_STATEMENT: &str = "browserid-key-statement-v1";

/// A parsed `v=browserid2` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
	/// The key hashes (`sha256:<base64url>`), in record order.
	pub keys: Vec<String>,
	/// The host that serves the support document, if not the domain itself.
	pub host: Option<String>,
}

fn is_sha256_hash(v: &str) -> bool {
	v.strip_prefix("sha256:")
		.and_then(|b| URL_SAFE_NO_PAD.decode(b).ok())
		.is_some_and(|d| d.len() == 32)
}

impl Record {
	/// Parses one TXT record. `None` if it is not a usable `v=browserid2`
	/// record: another version, a repeated field, too many keys, or no key
	/// with a known hash scheme.
	pub fn parse(txt: &str) -> Option<Record> {
		let (mut version, mut host, mut key_fields, mut keys) = (None, None, 0usize, Vec::new());
		for part in txt.split(';') {
			let Some((k, v)) = part.trim().split_once('=') else { continue };
			let (k, v) = (k.trim(), v.trim());
			match k {
				"v" => if version.replace(v).is_some() { return None },
				"host" => if host.replace(v).is_some() { return None },
				"key" => {
					key_fields += 1;
					if key_fields > MAX_RECORD_KEYS { return None; }
					if is_sha256_hash(v) {
						if keys.iter().any(|x: &String| x == v) { return None; }
						keys.push(v.to_string());
					}
				},
				_ => {},
			}
		}
		if version != Some("browserid2") || keys.is_empty() || host == Some("") { return None; }
		Some(Record { keys, host: host.map(str::to_string) })
	}

	/// Whether `other` names the same key set, in any order.
	pub fn same_keys(&self, other: &[String]) -> bool { same_set(&self.keys, other) }
}

/// Whether a TXT record claims to be a BrowserID v2 record at all. Records
/// with another `v` are ignored when looking for the one at a name.
pub fn is_v2_record(txt: &str) -> bool {
	txt.split(';').any(|p| p.trim().split_once('=').is_some_and(|(k, v)| k.trim() == "v" && v.trim() == "browserid2"))
}

pub fn same_set(a: &[String], b: &[String]) -> bool {
	a.len() == b.len() && a.iter().all(|x| b.contains(x))
}

/// An issuer's typed key, `mldsa44:<base64url>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerKey {
	typed: String,
	raw: Vec<u8>,
}

impl IssuerKey {
	/// `None` unless this is a well-formed `mldsa44` key: the only algorithm
	/// an issuer key may use.
	pub fn parse(typed: &str) -> Option<IssuerKey> {
		let raw = URL_SAFE_NO_PAD.decode(typed.strip_prefix("mldsa44:")?).ok()?;
		// One spelling per key: the canonical encoding of these bytes.
		if raw.len() != MLDSA44_KEY_LEN || URL_SAFE_NO_PAD.encode(&raw) != typed["mldsa44:".len()..] { return None; }
		Some(IssuerKey { typed: typed.to_string(), raw })
	}

	pub fn typed(&self) -> &str { &self.typed }

	fn digest(&self) -> [u8; 32] { Sha256::digest(self.typed.as_bytes()).into() }

	/// `sha256:<base64url>` of the typed key string: what a record lists.
	pub fn hash(&self) -> String { format!("sha256:{}", URL_SAFE_NO_PAD.encode(self.digest())) }

	/// The first 8 bytes of that digest, in hex: the `kid` of what it signs.
	pub fn id(&self) -> String { self.digest()[..8].iter().map(|b| format!("{b:02x}")).collect() }

	fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
		if signature.len() != MLDSA44_SIG_LEN { return false; }
		let Ok(enc) = <&ml_dsa::EncodedVerifyingKey<MlDsa44>>::try_from(&self.raw[..]) else { return false };
		let vk = ml_dsa::VerifyingKey::<MlDsa44>::decode(enc);
		let Ok(sig) = ml_dsa::Signature::<MlDsa44>::try_from(signature) else { return false };
		vk.verify(message, &sig).is_ok()
	}
}

#[derive(Deserialize)]
struct Header {
	alg: String,
	kid: Option<String>,
}

#[derive(Deserialize)]
struct StatementClaims {
	typ: String,
	iss: String,
	iat: i64,
	keys: Vec<String>,
}

/// Why a key statement does not authorize a change.
#[derive(Debug, PartialEq, Eq)]
pub enum StatementError {
	Malformed,
	WrongIssuer,
	WrongKeys,
	/// Issued before the key set it replaces was first attested: a replay.
	TooOld,
	FromTheFuture,
	/// Not signed by a key of the previous set.
	UnknownSigner,
	BadSignature,
}

/// Checks that `statement` authorizes changing `issuer`'s key set from
/// `previous` to `record`'s: it is for this issuer, lists exactly the
/// record's key hashes, is signed by a key in `previous` named by its
/// `kid`, and was issued at or after `not_before` and not in the future.
///
/// Returns the statement's `iat`.
pub fn verify_key_statement(statement: &str, issuer: &str, previous: &[IssuerKey], record: &Record, not_before: i64, now: i64) -> Result<i64, StatementError> {
	use StatementError::*;
	let mut parts = statement.split('.');
	let (Some(h), Some(c), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else { return Err(Malformed) };
	let decode = |p: &str| URL_SAFE_NO_PAD.decode(p).map_err(|_| Malformed);
	let header: Header = serde_json::from_slice(&decode(h)?).map_err(|_| Malformed)?;
	let claims: StatementClaims = serde_json::from_slice(&decode(c)?).map_err(|_| Malformed)?;
	let signature = decode(s)?;
	if claims.typ != TYP_KEY_STATEMENT { return Err(Malformed); }
	if claims.iss != issuer.to_ascii_lowercase() { return Err(WrongIssuer); }
	if !same_set(&claims.keys, &record.keys) { return Err(WrongKeys); }
	if claims.iat < not_before { return Err(TooOld); }
	if claims.iat > now + CLOCK_SKEW { return Err(FromTheFuture); }
	// The key is chosen by `kid`; `alg` is then checked against it and
	// never chooses anything.
	let kid = header.kid.ok_or(Malformed)?;
	let signer = previous.iter().find(|k| k.id() == kid).ok_or(UnknownSigner)?;
	if header.alg != "ML-DSA-44" { return Err(BadSignature); }
	let signed = &statement[..h.len() + 1 + c.len()];
	if !signer.verify(signed.as_bytes(), &signature) { return Err(BadSignature); }
	Ok(claims.iat)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[derive(Deserialize)]
	struct Fixture {
		issuer: String,
		old_key: String,
		new_key: String,
		old_key_hash: String,
		new_key_hash: String,
		old_key_id: String,
		old_record: String,
		new_record: String,
		statement: String,
		statement_iat: i64,
	}

	fn fixture() -> Fixture {
		serde_json::from_str(include_str!("../tests/fixtures/key-statement.json")).unwrap()
	}

	#[test]
	fn keys_hash_as_browserid_core_hashes_them() {
		let f = fixture();
		let old = IssuerKey::parse(&f.old_key).unwrap();
		assert_eq!(old.hash(), f.old_key_hash);
		assert_eq!(old.id(), f.old_key_id);
		assert_eq!(IssuerKey::parse(&f.new_key).unwrap().hash(), f.new_key_hash);
		// Only mldsa44, only the canonical spelling.
		assert!(IssuerKey::parse(&f.old_key.replace("mldsa44:", "rsa3072-pss-sha256:")).is_none());
		assert!(IssuerKey::parse(&f.old_key[8..]).is_none());
		assert!(IssuerKey::parse(&format!("{}=", f.old_key)).is_none());
		assert!(IssuerKey::parse("mldsa44:AAAA").is_none());
	}

	#[test]
	fn records_parse_as_browserid_core_parses_them() {
		let f = fixture();
		let old = Record::parse(&f.old_record).unwrap();
		assert_eq!(old, Record { keys: vec![f.old_key_hash.clone()], host: None });
		let new = Record::parse(&f.new_record).unwrap();
		assert_eq!(new.keys, vec![f.old_key_hash.clone(), f.new_key_hash.clone()]);
		assert_eq!(new.host.as_deref(), Some("idp.example.net"));
		assert!(new.same_keys(&[f.new_key_hash.clone(), f.old_key_hash.clone()]));
		assert!(!new.same_keys(&[f.old_key_hash.clone()]));

		let h = &f.old_key_hash;
		for bad in [
			format!("v=browserid1; key={h}"),
			format!("key={h}"),
			format!("v=browserid2; v=browserid2; key={h}"),
			format!("v=browserid2; key={h}; key={h}"),
			format!("v=browserid2; key={h}; host="),
			format!("v=browserid2; key={h}; host=a; host=b"),
			"v=browserid2".to_string(),
			"v=browserid2; key=sha512:abcd".to_string(),
			"v=browserid2; key=sha256:tooshort".to_string(),
			format!("v=browserid2{}", format!("; key={h}x").repeat(5)),
		] {
			assert!(Record::parse(&bad).is_none(), "{bad}");
		}
		// An unknown hash scheme is skipped; unknown fields are ignored.
		assert!(Record::parse(&format!("v=browserid2; key=sha512:abcd; key={h}; future=1")).is_some());
		assert!(is_v2_record(&f.old_record) && !is_v2_record("v=spf1 -all") && !is_v2_record("v=browserid1; key=x"));
	}

	#[test]
	fn a_statement_from_browserid_core_verifies() {
		let f = fixture();
		let previous = [IssuerKey::parse(&f.old_key).unwrap()];
		let record = Record::parse(&f.new_record).unwrap();
		let t = f.statement_iat;
		assert_eq!(verify_key_statement(&f.statement, &f.issuer, &previous, &record, t - 10, t), Ok(t));
		assert_eq!(verify_key_statement(&f.statement, "Example.COM", &previous, &record, t, t), Ok(t));
	}

	#[test]
	fn statement_refusals() {
		use StatementError::*;
		let f = fixture();
		let old = IssuerKey::parse(&f.old_key).unwrap();
		let new = IssuerKey::parse(&f.new_key).unwrap();
		let record = Record::parse(&f.new_record).unwrap();
		let t = f.statement_iat;
		let check = |st: &str, iss: &str, prev: &[IssuerKey], rec: &Record, nb: i64, now: i64| verify_key_statement(st, iss, prev, rec, nb, now);
		assert_eq!(check(&f.statement, "other.example", &[old.clone()], &record, 0, t), Err(WrongIssuer));
		assert_eq!(check(&f.statement, &f.issuer, &[old.clone()], &Record::parse(&f.old_record).unwrap(), 0, t), Err(WrongKeys));
		assert_eq!(check(&f.statement, &f.issuer, &[old.clone()], &record, t + 1, t + 1), Err(TooOld));
		assert_eq!(check(&f.statement, &f.issuer, &[old.clone()], &record, 0, t - CLOCK_SKEW - 1), Err(FromTheFuture));
		// The new key was not vouched for before, so it cannot introduce itself.
		assert_eq!(check(&f.statement, &f.issuer, &[new.clone()], &record, 0, t), Err(UnknownSigner));
		assert_eq!(check(&f.statement, &f.issuer, &[], &record, 0, t), Err(UnknownSigner));

		let parts: Vec<&str> = f.statement.split('.').collect();
		// A changed signature byte.
		let mut sig = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
		sig[100] ^= 1;
		let forged = format!("{}.{}.{}", parts[0], parts[1], URL_SAFE_NO_PAD.encode(&sig));
		assert_eq!(check(&forged, &f.issuer, &[old.clone()], &record, 0, t), Err(BadSignature));
		// A header naming another algorithm for the same key.
		let header = URL_SAFE_NO_PAD.encode(format!(r#"{{"alg":"PS256","kid":"{}","typ":"JWT"}}"#, f.old_key_id));
		let other_alg = format!("{}.{}.{}", header, parts[1], parts[2]);
		assert_eq!(check(&other_alg, &f.issuer, &[old.clone()], &record, 0, t), Err(BadSignature));
		// No kid.
		let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"ML-DSA-44","typ":"JWT"}"#);
		assert_eq!(check(&format!("{}.{}.{}", header, parts[1], parts[2]), &f.issuer, &[old.clone()], &record, 0, t), Err(Malformed));
		for junk in ["", "a.b", "a.b.c.d", "!!.!!.!!"] {
			assert_eq!(check(junk, &f.issuer, &[old.clone()], &record, 0, t), Err(Malformed));
		}
	}
}
