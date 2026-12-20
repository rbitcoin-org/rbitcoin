//! P-521 Schnorr signature verification (rbitcoin-org/bips:
//! bip-p521-schnorr), from the libsecp521r1 C library vendored under
//! `libsecp521r1/` at the commit the reference branch of Bitcoin Core uses
//! (see `README.md`).
//!
//! This crate is the one place that calls it. [`verify`] mirrors Core's
//! `P521Verify` (`src/script/p521.cpp`).

use std::ffi::{c_int, c_uchar};
use std::sync::Once;

/// P-521 public key length: packed66, x with the y parity in the top bit.
pub const P521_PUBKEY_LEN: usize = 66;
/// P-521 signature length: the packed66 point R ‖ s, 66 bytes big-endian.
#[doc(hidden)]
pub const P521_SIG_LEN: usize = 132;

/// `secp521r1_pubkey` (`secp521r1.h`): opaque bytes.
#[repr(C)]
struct P521Pubkey {
    data: [c_uchar; 132],
}

/// `secp521r1_context`: only ever behind a pointer. Opaque as the
/// Rustonomicon advises: neither `Send`, `Sync` nor `Unpin`.
#[repr(C)]
struct P521Context {
    _data: (),
    _marker: std::marker::PhantomData<(*mut u8, std::marker::PhantomPinned)>,
}

extern "C" {
    static secp521r1_context_static: *const P521Context;
    fn secp521r1_selftest();
    fn secp521r1_ec_pubkey_parse(
        ctx: *const P521Context,
        pubkey: *mut P521Pubkey,
        input: *const c_uchar,
        inputlen: usize,
    ) -> c_int;
    fn secp521r1_schnorrsig_verify(
        ctx: *const P521Context,
        sig132: *const c_uchar,
        msg: *const c_uchar,
        msglen: usize,
        pubkey: *const P521Pubkey,
    ) -> c_int;
}

/// Runs the library's self test once, as it asks before its static context
/// is used. A failure aborts in C.
fn selftest() {
    static SELFTEST: Once = Once::new();
    SELFTEST.call_once(|| {
        // SAFETY: the self test takes no arguments and touches no Rust memory.
        unsafe { secp521r1_selftest() }
    });
}

/// Verify a P-521 Schnorr signature (66-byte packed66 key, 132-byte
/// signature) over `msg`. False for any other sizes, a key that is not a
/// curve point, or an invalid signature. Thread-safe.
#[must_use]
pub fn verify(sig: &[u8], pubkey: &[u8], msg: &[u8]) -> bool {
    selftest();
    // Only the 66-byte packed66 key: the C parser also takes SEC1
    // compressed and uncompressed keys, which are not P-521 tapscript keys,
    // so the length passed is the constant, never the caller's.
    if pubkey.len() != P521_PUBKEY_LEN || sig.len() != P521_SIG_LEN {
        return false;
    }
    let mut pk = P521Pubkey { data: [0; 132] };
    // SAFETY: `pubkey` is 66 bytes and `sig` 132, as the C functions read;
    // `pk` is a valid out-parameter; `msg` is read for `msg.len()` bytes; the
    // static context is a valid constant that supports parsing and
    // verification.
    unsafe {
        secp521r1_ec_pubkey_parse(
            secp521r1_context_static,
            &mut pk,
            pubkey.as_ptr(),
            P521_PUBKEY_LEN,
        ) == 1
            && secp521r1_schnorrsig_verify(
                secp521r1_context_static,
                sig.as_ptr(),
                msg.as_ptr(),
                msg.len(),
                &pk,
            ) == 1
    }
}
