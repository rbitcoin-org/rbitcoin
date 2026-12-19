//! Verify-only provisional Waystone forms. See docs/waystone.md for the wire
//! format and transcript. No script activation or signing policy lives here.

use bitcoin::secp256k1::{schnorr, Message, XOnlyPublicKey};
use bitcoin_hashes::{sha512, Hash, HashEngine};
use p521::elliptic_curve::{ff::PrimeField, point::DecompressPoint, sec1::ToSec1Point};
use p521::{AffinePoint, FieldBytes, ProjectivePoint, Scalar};

use crate::{script::crypto::SECP, shrincs};

const K1: u8 = 4;
const P521: u8 = 2;
const SHRINCS: u8 = 1;

/// A structurally valid key. Point decompression waits until after charging.
#[derive(Clone, Copy)]
pub struct Key<'a> {
    version: u8,
    k1: Option<&'a [u8; 32]>,
    p521: Option<&'a [u8; 66]>,
    shrincs: Option<&'a [u8; 48]>,
}

/// The exact component boundaries, without a script hash-type byte.
pub struct Signature<'a> {
    k1: Option<(&'a [u8; 32], &'a [u8; 64])>,
    p521: Option<(&'a [u8; 66], &'a [u8; 131])>,
    shrincs: Option<(&'a [u8; 48], &'a [u8])>,
}

fn take<'a, const N: usize>(bytes: &mut &'a [u8]) -> Option<&'a [u8; N]> {
    let (head, tail) = bytes.split_first_chunk()?;
    *bytes = tail;
    Some(head)
}

impl<'a> Key<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let (&version, mut bytes) = bytes.split_first()?;
        if !matches!(version, 1..=3 | 5..=7) {
            return None;
        }
        let k1 = if version & K1 != 0 {
            Some(take(&mut bytes)?)
        } else {
            None
        };
        let p521 = if version & P521 != 0 {
            Some(take(&mut bytes)?)
        } else {
            None
        };
        let shrincs = if version & SHRINCS != 0 {
            Some(take(&mut bytes)?)
        } else {
            None
        };
        bytes.is_empty().then_some(Self {
            version,
            k1,
            p521,
            shrincs,
        })
    }

    pub(crate) fn version(self) -> u8 {
        self.version
    }

    pub fn signature(self, mut body: &'a [u8]) -> Option<Signature<'a>> {
        let k1 = match self.k1 {
            Some(pk) => Some((pk, take(&mut body)?)),
            None => None,
        };
        let p521 = match self.p521 {
            Some(pk) => Some((pk, take(&mut body)?)),
            None => None,
        };
        let shrincs = match self.shrincs {
            Some(pk) if body.len() == shrincs::signature_size(*body.first()?) => Some((pk, body)),
            None if body.is_empty() => None,
            _ => return None,
        };
        Some(Signature { k1, p521, shrincs })
    }
}

impl Signature<'_> {
    /// Provisional validation weight. Sum the charges before curve or hash work.
    pub(crate) fn cost(&self) -> i64 {
        let pq = match self.shrincs {
            Some((_, [shrincs::STATELESS_INDICATOR, ..])) => 750,
            Some(_) => 75,
            None => 0,
        };
        50 * i64::from(self.k1.is_some()) + 200 * i64::from(self.p521.is_some()) + pq
    }

    pub fn verify(&self, digest: &[u8; 32]) -> bool {
        // Each component signs the digest followed by all preceding signatures.
        let mut transcript = [0; 32 + 64 + 131];
        transcript[..32].copy_from_slice(digest);
        let mut len = 32;
        if let Some((pk, sig)) = self.k1 {
            let (Ok(key), Ok(s)) = (
                XOnlyPublicKey::from_slice(pk),
                schnorr::Signature::from_slice(sig),
            ) else {
                return false;
            };
            if SECP
                .with(|ctx| ctx.verify_schnorr(&s, &Message::from_digest(*digest), &key))
                .is_err()
            {
                return false;
            }
            transcript[len..len + 64].copy_from_slice(sig);
            len += 64;
        }
        if let Some((pk, sig)) = self.p521 {
            if !verify_p521(pk, sig, &transcript[..len]) {
                return false;
            }
            transcript[len..len + 131].copy_from_slice(sig);
            len += 131;
        }
        self.shrincs.is_none_or(|(pk, sig)| {
            shrincs::verify(pk, &transcript[..len], b"Waystone", sig).is_ok()
        })
    }
}

fn verify_p521(pk: &[u8; 66], sig: &[u8; 131], msg: &[u8]) -> bool {
    if sig[0] > 3 || pk[0] > 1 {
        return false;
    }
    let mut r = [0; 66];
    r[0] = sig[0] >> 1;
    r[1..].copy_from_slice(&sig[1..66]);
    let mut encoded = FieldBytes::default();
    encoded[0] = sig[0] & 1;
    encoded[1..].copy_from_slice(&sig[66..]);
    let Some(s) = Option::<Scalar>::from(Scalar::from_repr(encoded)) else {
        return false;
    };
    let mut x = FieldBytes::default();
    x.copy_from_slice(pk);
    let Some(p) = Option::<AffinePoint>::from(AffinePoint::decompress(&x, 0.into())) else {
        return false;
    };

    let tag = sha512::Hash::hash(b"Waystone/P521/challenge");
    let mut engine = sha512::Hash::engine();
    for bytes in [&tag[..], &tag[..], &r, pk, msg] {
        engine.input(bytes);
    }
    // A SHA512 value is always below the group order.
    let mut e = FieldBytes::default();
    e[2..].copy_from_slice(&sha512::Hash::from_engine(engine)[..]);
    let Some(e) = Option::<Scalar>::from(Scalar::from_repr(e)) else {
        return false;
    };
    let point = ProjectivePoint::GENERATOR * s - ProjectivePoint::from(p) * e;
    let compressed = point.to_affine().to_sec1_point(true);
    // Prefix 02 also excludes the identity. Exact x comparison rejects r >= p.
    compressed.as_bytes().split_first() == Some((&2, r.as_slice()))
}
