//! JSON replies. Under 4 KiB encodes on the caller. At 4 KiB and above,
//! encoding runs on `rbtc-scripts-*`. The store join stays where it was.

use rbitcoin_net::json_is_cpu_heavy;
use serde_json::Value;
use std::sync::Arc;

/// Encode `v`. A heavy body hops to `rbtc-scripts-*`. A light body encodes here.
///
/// The `Arc` moves into the script job. Callers that already own the value
/// do not clone it on the waiting task. `Err` means the worker dropped the
/// reply.
#[allow(clippy::result_unit_err)] // Err is only the script worker dropping the reply
#[doc(hidden)]
pub async fn encode_json_body(v: Arc<Value>) -> Result<Vec<u8>, ()> {
    if !json_is_cpu_heavy(&v) {
        return Ok(serde_json::to_vec(v.as_ref()).unwrap_or_else(|_| b"{}".to_vec()));
    }
    rbitcoin_consensus::script_pool::run_cpu(move || {
        serde_json::to_vec(v.as_ref()).unwrap_or_else(|_| b"{}".to_vec())
    })
    .await
    .ok_or(())
}
