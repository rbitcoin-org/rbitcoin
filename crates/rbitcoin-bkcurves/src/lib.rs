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
/// bk383 signature length (R.x ‖ s).
pub const BK383_SIG_LEN: usize = 96;
/// bk511 public key length.
pub const BK511_PUBKEY_LEN: usize = 64;
/// bk511 signature length.
pub const BK511_SIG_LEN: usize = 128;

/// `bk383_pubkey` (`bk383.h`): opaque bytes.
#[repr(C)]
struct Bk383Pubkey {
    data: [c_uchar; 144],
}

/// `bk511_pubkey` (`bk511.h`): opaque bytes.
#[repr(C)]
struct Bk511Pubkey {
    data: [c_uchar; 192],
}

extern "C" {
    fn bk383_init() -> c_int;
    fn bk383_pubkey_parse(pubkey: *mut Bk383Pubkey, input48: *const c_uchar) -> c_int;
    fn bk383_schnorr_verify(
        sig96: *const c_uchar,
        msg: *const c_uchar,
        msglen: usize,
        pubkey: *const Bk383Pubkey,
    ) -> c_int;
    fn bk511_init() -> c_int;
    fn bk511_pubkey_parse(pubkey: *mut Bk511Pubkey, input64: *const c_uchar) -> c_int;
    fn bk511_schnorr_verify(
        sig128: *const c_uchar,
        msg: *const c_uchar,
        msglen: usize,
        pubkey: *const Bk511Pubkey,
    ) -> c_int;
}

/// Builds both curves' tables once. The C inits are not thread-safe, so
/// every caller goes through this `Once`. bk511 picks its field backend for
/// this CPU here; the dispatching build always has the portable one, so
/// neither init can fail.
fn init() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        // SAFETY: the inits take no arguments; `Once` runs them exactly once
        // and before any parse or verify below.
        let ok = unsafe { bk383_init() == 1 && bk511_init() == 1 };
        assert!(ok, "libbkcurves init failed");
    });
}

/// Verify a bk383 (48-byte key, 96-byte signature) or bk511 (64-byte key,
/// 128-byte signature) Schnorr signature over `msg`. False for any other
/// sizes, a key that is not a curve point, or an invalid signature.
/// Thread-safe.
#[must_use]
pub fn verify(sig: &[u8], pubkey: &[u8], msg: &[u8]) -> bool {
    init();
    match (pubkey.len(), sig.len()) {
        (BK383_PUBKEY_LEN, BK383_SIG_LEN) => {
            let mut pk = Bk383Pubkey { data: [0; 144] };
            // SAFETY: `pubkey` is 48 bytes and `sig` 96, as the C functions
            // read; `pk` is a valid out-parameter; `msg` is read for
            // `msg.len()` bytes; init has run.
            unsafe {
                bk383_pubkey_parse(&mut pk, pubkey.as_ptr()) == 1
                    && bk383_schnorr_verify(sig.as_ptr(), msg.as_ptr(), msg.len(), &pk) == 1
            }
        }
        (BK511_PUBKEY_LEN, BK511_SIG_LEN) => {
            let mut pk = Bk511Pubkey { data: [0; 192] };
            // SAFETY: as above, with the 64-byte key and 128-byte signature
            // bk511 reads.
            unsafe {
                bk511_pubkey_parse(&mut pk, pubkey.as_ptr()) == 1
                    && bk511_schnorr_verify(sig.as_ptr(), msg.as_ptr(), msg.len(), &pk) == 1
            }
        }
        _ => false,
    }
}
