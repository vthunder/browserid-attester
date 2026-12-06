//! The attester's zone: a zone at the root name, signed with DNSSEC
//! algorithm 18 (ML-DSA-44, draft-westerbaan-dnssec-mldsa-04).

use dnssec_prover::rr::{DnsKey, Name, RRSig, Txt, TxtBytes, DS, RR};
use dnssec_prover::ser::write_rr;
use ml_dsa::{KeyExport, Keypair, MlDsa44, SignatureEncoding, Signer, SigningKey};
use sha2::{Digest, Sha256};

/// DNSSEC algorithm number for ML-DSA-44.
pub const ALGORITHM: u8 = 18;
/// The longest an RRSIG may be valid (protocol v2 §3.4).
pub const MAX_SIGNATURE_LIFETIME: u32 = 7 * 86400;
/// Inception is set this far back to tolerate verifier clock skew.
pub const INCEPTION_SKEW: u32 = 3600;
const TTL: u32 = 300;
const TYPE_TXT: u16 = 16;
const TYPE_DNSKEY: u16 = 48;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
	/// A TXT record's data does not fit the DNS limits.
	RecordTooLong,
	/// No records were given.
	EmptySet,
	/// The requested lifetime is zero or above [`MAX_SIGNATURE_LIFETIME`].
	BadLifetime,
}

/// The attester's signing key.
pub struct ZoneKey {
	sk: SigningKey<MlDsa44>,
	dnskey: DnsKey,
}

impl ZoneKey {
	/// Derives the key from a 32-byte ML-DSA seed.
	pub fn from_seed(seed: &[u8; 32]) -> Self {
		let sk = SigningKey::<MlDsa44>::from_seed(&(*seed).into());
		let dnskey = DnsKey {
			name: root(), flags: 257, protocol: 3, alg: ALGORITHM,
			pubkey: sk.verifying_key().to_bytes().to_vec(),
		};
		ZoneKey { sk, dnskey }
	}

	/// The zone's DNSKEY record.
	pub fn dnskey(&self) -> &DnsKey { &self.dnskey }

	/// The DS record verifiers pin as the attester anchor (digest type 2).
	pub fn anchor(&self) -> DS {
		let k = &self.dnskey;
		let mut h = Sha256::new();
		h.update([0u8]); // owner name "."
		h.update(k.flags.to_be_bytes());
		h.update([k.protocol, k.alg]);
		h.update(&k.pubkey);
		DS { name: root(), key_tag: k.key_tag(), alg: ALGORITHM, digest_type: 2, digest: h.finalize().to_vec() }
	}

	/// Signs the TXT RRset at `owner`, verbatim, and returns an RFC 9102
	/// proof: the records, their RRSIG, the DNSKEY and its RRSIG.
	///
	/// `records` is the data of every TXT record at the name, in any order.
	pub fn sign_txt(&self, owner: &Name, records: &[&[u8]], now: u32, lifetime: u32) -> Result<Vec<u8>, Error> {
		if records.is_empty() { return Err(Error::EmptySet); }
		if lifetime == 0 || lifetime > MAX_SIGNATURE_LIFETIME { return Err(Error::BadLifetime); }
		let mut txts = Vec::with_capacity(records.len());
		for data in records {
			let data = TxtBytes::new(data).map_err(|_| Error::RecordTooLong)?;
			txts.push(RR::Txt(Txt { name: owner.clone(), data }));
		}
		let txt_sig = self.sign_rrset(&mut txts, TYPE_TXT, owner, now, lifetime);
		let mut keys = vec![RR::DnsKey(self.dnskey.clone())];
		let key_sig = self.sign_rrset(&mut keys, TYPE_DNSKEY, &root(), now, lifetime);

		let mut proof = Vec::new();
		for rr in &txts { write(rr, &mut proof); }
		write_rr(&txt_sig, TTL, &mut proof);
		write_rr(&self.dnskey, TTL, &mut proof);
		write_rr(&key_sig, TTL, &mut proof);
		Ok(proof)
	}

	/// RFC 4034 §3.1.8.1: the RRSIG RDATA without the signature, then the
	/// RRset in canonical order. ML-DSA signs this whole, with no pre-hash.
	fn sign_rrset(&self, rrs: &mut Vec<RR>, ty: u16, owner: &Name, now: u32, lifetime: u32) -> RRSig {
		let mut sig = RRSig {
			name: owner.clone(), ty, alg: ALGORITHM, labels: owner.labels(), orig_ttl: TTL,
			expiration: now + lifetime, inception: now.saturating_sub(INCEPTION_SKEW),
			key_tag: self.dnskey.key_tag(), key_name: root(), signature: Vec::new(),
		};
		let mut data = Vec::new();
		data.extend(ty.to_be_bytes());
		data.push(ALGORITHM);
		data.push(sig.labels);
		data.extend(TTL.to_be_bytes());
		data.extend(sig.expiration.to_be_bytes());
		data.extend(sig.inception.to_be_bytes());
		data.extend(sig.key_tag.to_be_bytes());
		data.push(0); // signer name "."
		rrs.sort();
		for rr in rrs.iter() { write(rr, &mut data); }
		sig.signature = self.sk.sign(&data).to_bytes().to_vec();
		sig
	}
}

fn root() -> Name { Name::try_from(".").expect("root name") }

fn write(rr: &RR, out: &mut Vec<u8>) {
	match rr {
		RR::Txt(r) => write_rr(r, TTL, out),
		RR::DnsKey(r) => write_rr(r, TTL, out),
		_ => unreachable!("the zone signs only TXT and DNSKEY"),
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use dnssec_prover::ser::parse_rr_stream;
	use dnssec_prover::validation::{verify_rr_stream, verify_rr_stream_with_anchors};

	const NOW: u32 = 1_800_000_000;
	const RECORD: &[u8] = b"v=browserid2; key=sha256:UGXzZAaZixx-5UdVLgh5xMT8hR-p7FOXYESTi-4k6UQ; host=browserid.me";

	fn key() -> ZoneKey { ZoneKey::from_seed(&[7u8; 32]) }
	fn owner() -> Name { Name::try_from("_browserid.example.com.").unwrap() }

	#[test]
	fn answer_validates_under_the_anchor_and_is_verbatim() {
		let key = key();
		let proof = key.sign_txt(&owner(), &[RECORD], NOW, MAX_SIGNATURE_LIFETIME).unwrap();
		let rrs = parse_rr_stream(&proof).unwrap();
		let v = verify_rr_stream_with_anchors(&rrs, &[key.anchor()]).expect("valid");
		assert_eq!(v.valid_from, (NOW - INCEPTION_SKEW) as u64);
		assert_eq!(v.expires, (NOW + MAX_SIGNATURE_LIFETIME) as u64);
		let found = v.resolve_name(&owner());
		assert_eq!(found.len(), 1);
		match found[0] { RR::Txt(t) => assert_eq!(t.data.as_vec(), RECORD), _ => panic!("not TXT") }
	}

	#[test]
	fn every_record_at_the_name_is_signed() {
		let key = key();
		let proof = key.sign_txt(&owner(), &[RECORD, b"v=spf1 -all"], NOW, 3600).unwrap();
		let rrs = parse_rr_stream(&proof).unwrap();
		let v = verify_rr_stream_with_anchors(&rrs, &[key.anchor()]).expect("valid");
		assert_eq!(v.resolve_name(&owner()).len(), 2);
	}

	#[test]
	fn answer_is_rejected_under_the_iana_root_and_another_anchor() {
		let proof = key().sign_txt(&owner(), &[RECORD], NOW, 3600).unwrap();
		let rrs = parse_rr_stream(&proof).unwrap();
		assert!(verify_rr_stream(&rrs).is_err());
		let other = ZoneKey::from_seed(&[8u8; 32]).anchor();
		assert!(verify_rr_stream_with_anchors(&rrs, &[other]).is_err());
	}

	#[test]
	fn lifetime_is_capped_at_seven_days() {
		let key = key();
		assert_eq!(key.sign_txt(&owner(), &[RECORD], NOW, MAX_SIGNATURE_LIFETIME + 1), Err(Error::BadLifetime));
		assert_eq!(key.sign_txt(&owner(), &[RECORD], NOW, 0), Err(Error::BadLifetime));
		assert_eq!(key.sign_txt(&owner(), &[], NOW, 3600), Err(Error::EmptySet));
	}

	#[test]
	fn draft_key_tag() {
		// draft-westerbaan-dnssec-mldsa-04 §6 uses seed 00..1f; its key tag
		// does not depend on the owner name.
		let mut seed = [0u8; 32];
		for (i, b) in seed.iter_mut().enumerate() { *b = i as u8; }
		assert_eq!(ZoneKey::from_seed(&seed).dnskey().key_tag(), 59829);
	}
}
