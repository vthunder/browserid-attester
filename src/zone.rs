//! The attester's zone: a zone at the root name, signed with DNSSEC
//! algorithm 18 (ML-DSA-44, draft-westerbaan-dnssec-mldsa-04).

use dnssec_prover::rr::{DnsKey, NSec, NSecTypeMask, Name, RRSig, Txt, TxtBytes, DS, RR};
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
const TYPE_RRSIG: u16 = 46;
const TYPE_NSEC: u16 = 47;
/// The longest name a denial can be made for: the NSEC's next name adds two bytes.
pub const MAX_DENIABLE_NAME_LEN: usize = 250;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
	/// A TXT record's data does not fit the DNS limits.
	RecordTooLong,
	/// No records were given.
	EmptySet,
	/// The requested lifetime is zero or above [`MAX_SIGNATURE_LIFETIME`].
	BadLifetime,
	/// The name is too long to deny.
	NameTooLong,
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

	/// The raw ML-DSA-44 public key.
	pub fn public_key(&self) -> &[u8] { &self.dnskey.pubkey }

	/// Signs something that is not DNS data. `context` is the ML-DSA context
	/// string; DNSSEC signatures use the empty one, so a signature made here
	/// can never pass as an RRSIG, nor the reverse.
	pub fn sign_other(&self, context: &'static [u8], message: &[u8]) -> Vec<u8> {
		assert!(!context.is_empty() && context.len() <= 255);
		self.sk.expanded_key().sign_deterministic(message, context).expect("context is at most 255 bytes").to_bytes().to_vec()
	}

	/// Signs the TXT RRset at `owner`, verbatim, and returns an RFC 9102
	/// proof: the records, their RRSIG, the DNSKEY and its RRSIG.
	///
	/// `records` is the data of every TXT record at the name, in any order.
	pub fn sign_txt(&self, owner: &Name, records: &[&[u8]], now: u32, lifetime: u32) -> Result<Vec<u8>, Error> {
		let mut proof = self.txt_rrset(owner, records, now, lifetime)?;
		proof.extend(self.dnskey_rrset(now, lifetime)?);
		Ok(proof)
	}

	/// Signs a denial for `owner` and returns it as a proof: the NSEC, its
	/// RRSIG, the DNSKEY and its RRSIG.
	pub fn sign_denial(&self, owner: &Name, now: u32, lifetime: u32) -> Result<Vec<u8>, Error> {
		let mut proof = self.denial_rrset(owner, now, lifetime)?;
		proof.extend(self.dnskey_rrset(now, lifetime)?);
		Ok(proof)
	}

	/// The TXT records at `owner` and their RRSIG, in wire format.
	pub fn txt_rrset(&self, owner: &Name, records: &[&[u8]], now: u32, lifetime: u32) -> Result<Vec<u8>, Error> {
		if records.is_empty() { return Err(Error::EmptySet); }
		check_lifetime(lifetime)?;
		let mut txts = Vec::with_capacity(records.len());
		for data in records {
			let data = TxtBytes::new(data).map_err(|_| Error::RecordTooLong)?;
			txts.push(RR::Txt(Txt { name: owner.clone(), data }));
		}
		let sig = self.sign_rrset(&mut txts, TYPE_TXT, owner, now, lifetime);
		let mut out = Vec::new();
		for rr in &txts { write(rr, &mut out); }
		write_rr(&sig, TTL, &mut out);
		Ok(out)
	}

	/// A denial for `owner` and its RRSIG, in wire format: an NSEC at the
	/// name itself that lists only RRSIG and NSEC. It says the name has no
	/// TXT record. The next name is the smallest name after the owner, so
	/// the record says nothing about any other name.
	pub fn denial_rrset(&self, owner: &Name, now: u32, lifetime: u32) -> Result<Vec<u8>, Error> {
		check_lifetime(lifetime)?;
		if owner.as_str().len() > MAX_DENIABLE_NAME_LEN { return Err(Error::NameTooLong); }
		let mut next_name = b"\0.".to_vec();
		next_name.extend(owner.as_str().trim_start_matches('.').as_bytes());
		let nsec = NSec { name: owner.clone(), next_name, types: NSecTypeMask::from_types(&[TYPE_RRSIG, TYPE_NSEC]) };
		let mut nsecs = vec![RR::NSec(nsec)];
		let sig = self.sign_rrset(&mut nsecs, TYPE_NSEC, owner, now, lifetime);
		let mut out = Vec::new();
		write(&nsecs[0], &mut out);
		write_rr(&sig, TTL, &mut out);
		Ok(out)
	}

	/// The zone's DNSKEY and its RRSIG, in wire format.
	pub fn dnskey_rrset(&self, now: u32, lifetime: u32) -> Result<Vec<u8>, Error> {
		check_lifetime(lifetime)?;
		let mut keys = vec![RR::DnsKey(self.dnskey.clone())];
		let sig = self.sign_rrset(&mut keys, TYPE_DNSKEY, &root(), now, lifetime);
		let mut out = Vec::new();
		write_rr(&self.dnskey, TTL, &mut out);
		write_rr(&sig, TTL, &mut out);
		Ok(out)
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

fn check_lifetime(lifetime: u32) -> Result<(), Error> {
	if lifetime == 0 || lifetime > MAX_SIGNATURE_LIFETIME { Err(Error::BadLifetime) } else { Ok(()) }
}

fn root() -> Name { Name::try_from(".").expect("root name") }

fn write(rr: &RR, out: &mut Vec<u8>) {
	match rr {
		RR::Txt(r) => write_rr(r, TTL, out),
		RR::DnsKey(r) => write_rr(r, TTL, out),
		RR::NSec(r) => write_rr(r, TTL, out),
		_ => unreachable!("the zone signs only TXT, NSEC and DNSKEY"),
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
	fn denial_proves_no_txt_for_that_name_only() {
		let key = key();
		let proof = key.sign_denial(&owner(), NOW, MAX_SIGNATURE_LIFETIME).unwrap();
		let rrs = parse_rr_stream(&proof).unwrap();
		let v = verify_rr_stream_with_anchors(&rrs, &[key.anchor()]).expect("valid");
		assert!(v.nsec_proves_no_data(&owner(), 16));
		assert!(!v.nsec_proves_no_data(&Name::try_from("_browserid.example.org.").unwrap(), 16));
		assert!(v.resolve_name(&owner()).is_empty());
		assert_eq!(v.expires, (NOW + MAX_SIGNATURE_LIFETIME) as u64);
		// A positive answer is not a denial, and a denial is not valid elsewhere.
		let pos = key.sign_txt(&owner(), &[RECORD], NOW, 3600).unwrap();
		let pos = parse_rr_stream(&pos).unwrap();
		assert!(!verify_rr_stream_with_anchors(&pos, &[key.anchor()]).unwrap().nsec_proves_no_data(&owner(), 16));
		assert!(verify_rr_stream(&rrs).is_err());
		let long = Name::try_from(format!("{}.example.", ["a".repeat(60), "b".repeat(60), "c".repeat(60), "d".repeat(60)].join("."))).unwrap();
		assert_eq!(key.sign_denial(&long, NOW, 3600), Err(Error::NameTooLong));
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
