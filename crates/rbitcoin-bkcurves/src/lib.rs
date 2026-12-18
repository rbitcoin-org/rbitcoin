//! bk383 and bk511 Schnorr signature verification (rbitcoin-org/bips:
//! bip-bk-curves, bip-bk-schnorr), from the libbkcurves C library vendored
//! under `libbkcurves/` at the commit the reference branch of Bitcoin Core
//! uses (see `README.md`).
//!
//! This crate is the one place that calls it. [`verify`] mirrors Core's
//! `BkVerify` (`src/script/bkcurves.cpp`).

use std::ffi::{c_int, c_uchar};
use std::sync::Once;

/// bk383 public key length: x with the y parity in the top bit.
pub const BK383_PUBKEY_LEN: usize = 48;
/// bk383 signature length: the encoded point R (x with the y parity in the
/// top bit) ‖ s.
#[doc(hidden)]
pub const BK383_SIG_LEN: usize = 96;
/// bk511 public key length.
pub const BK511_PUBKEY_LEN: usize = 64;
/// bk511 signature length, encoded as for bk383.
#[doc(hidden)]
pub const BK511_SIG_LEN: usize = 128;

/// `bk383_pubkey` (`bk383.h`): opaque bytes.
#[repr(C)]
struct Bk383Pubkey {
    data: [c_uchar; 96],
}

/// `bk511_pubkey` (`bk511.h`): opaque bytes.
#[repr(C)]
struct Bk511Pubkey {
    data: [c_uchar; 128],
}

/// `bk383_context` / `bk511_context`: only ever behind a pointer. Opaque as
/// the Rustonomicon advises: neither `Send`, `Sync` nor `Unpin`.
#[repr(C)]
struct BkContext {
    _data: (),
    _marker: std::marker::PhantomData<(*mut u8, std::marker::PhantomPinned)>,
}

extern "C" {
    static bk383_context_static: *const BkContext;
    fn bk383_selftest();
    fn bk383_ec_pubkey_parse(
        ctx: *const BkContext,
        pubkey: *mut Bk383Pubkey,
        input: *const c_uchar,
        inputlen: usize,
    ) -> c_int;
    fn bk383_schnorrsig_verify(
        ctx: *const BkContext,
        sig96: *const c_uchar,
        msg: *const c_uchar,
        msglen: usize,
        pubkey: *const Bk383Pubkey,
    ) -> c_int;
    static bk511_context_static: *const BkContext;
    fn bk511_selftest();
    fn bk511_ec_pubkey_parse(
        ctx: *const BkContext,
        pubkey: *mut Bk511Pubkey,
        input: *const c_uchar,
        inputlen: usize,
    ) -> c_int;
    fn bk511_schnorrsig_verify(
        ctx: *const BkContext,
        sig128: *const c_uchar,
        msg: *const c_uchar,
        msglen: usize,
        pubkey: *const Bk511Pubkey,
    ) -> c_int;
}

/// Runs both curves' self tests once, as the libraries ask before their
/// static contexts are used. A failure aborts in C.
fn selftest() {
    static SELFTEST: Once = Once::new();
    SELFTEST.call_once(|| {
        // SAFETY: the self tests take no arguments and touch no Rust memory.
        unsafe {
            bk383_selftest();
            bk511_selftest();
        }
    });
}

/// Verify a bk383 (48-byte key, 96-byte signature) or bk511 (64-byte key,
/// 128-byte signature) Schnorr signature over `msg`. False for any other
/// sizes, a key that is not a curve point, or an invalid signature.
/// Thread-safe.
#[must_use]
pub fn verify(sig: &[u8], pubkey: &[u8], msg: &[u8]) -> bool {
    selftest();
    // Only the 48- and 64-byte compressed keys: the C parsers also take
    // uncompressed and hybrid keys, which are not bk keys, so the length
    // passed is the constant, never the caller's.
    match (pubkey.len(), sig.len()) {
        (BK383_PUBKEY_LEN, BK383_SIG_LEN) => {
            let mut pk = Bk383Pubkey { data: [0; 96] };
            // SAFETY: `pubkey` is 48 bytes and `sig` 96, as the C functions
            // read; `pk` is a valid out-parameter; `msg` is read for
            // `msg.len()` bytes; the static context is a valid constant that
            // supports parsing and verification.
            unsafe {
                bk383_ec_pubkey_parse(
                    bk383_context_static,
                    &mut pk,
                    pubkey.as_ptr(),
                    BK383_PUBKEY_LEN,
                ) == 1
                    && bk383_schnorrsig_verify(
                        bk383_context_static,
                        sig.as_ptr(),
                        msg.as_ptr(),
                        msg.len(),
                        &pk,
                    ) == 1
            }
        }
        (BK511_PUBKEY_LEN, BK511_SIG_LEN) => {
            let mut pk = Bk511Pubkey { data: [0; 128] };
            // SAFETY: as above, with the 64-byte key and 128-byte signature
            // bk511 reads.
            unsafe {
                bk511_ec_pubkey_parse(
                    bk511_context_static,
                    &mut pk,
                    pubkey.as_ptr(),
                    BK511_PUBKEY_LEN,
                ) == 1
                    && bk511_schnorrsig_verify(
                        bk511_context_static,
                        sig.as_ptr(),
                        msg.as_ptr(),
                        msg.len(),
                        &pk,
                    ) == 1
            }
        }
        _ => false,
    }
}
