//! Which JSON and transaction work is too big for a Tokio worker, and the hop
//! to `rbtc-scripts-*` for it.

use crate::reactor::assert_not_reactor;
use serde_json::Value;

/// JSON or transaction bytes at or above this are not parsed, decoded, or
/// encoded on a Tokio worker. Such work goes to `rbtc-scripts-*`.
pub const JSON_CPU_MIN: usize = 4096;

/// Panics on a Tokio worker when `bytes` is at least [`JSON_CPU_MIN`].
pub fn assert_light_on_reactor(bytes: usize, what: &'static str) {
    if bytes >= JSON_CPU_MIN {
        assert_not_reactor(what);
    }
}

/// Run `work` on `bytes` of JSON or transactions: here when they are light,
/// else on `rbtc-scripts-*`. A panic in `work` panics the caller.
pub async fn heavy_off_reactor<T: Send + 'static>(
    bytes: usize,
    work: impl FnOnce() -> T + Send + 'static,
) -> T {
    if bytes < JSON_CPU_MIN {
        return work();
    }
    rbitcoin_consensus::script_pool::run_cpu(work)
        .await
        .expect("rbtc-scripts job")
}

/// True when a lower bound of the encoded size reaches [`JSON_CPU_MIN`].
/// The walk stops at that bound.
#[doc(hidden)]
pub fn json_is_cpu_heavy(v: &Value) -> bool {
    let mut left = JSON_CPU_MIN;
    walk(v, &mut left)
}

fn take(left: &mut usize, n: usize) -> bool {
    if n >= *left {
        *left = 0;
        true
    } else {
        *left -= n;
        false
    }
}

fn walk(v: &Value, left: &mut usize) -> bool {
    if *left == 0 {
        return true;
    }
    match v {
        Value::Null => take(left, 4),
        Value::Bool(true) => take(left, 4),
        Value::Bool(false) => take(left, 5),
        Value::Number(_) => take(left, 1),
        Value::String(s) => take(left, s.len().saturating_add(2)),
        Value::Array(items) => {
            if take(left, 1) {
                return true;
            }
            for (i, item) in items.iter().enumerate() {
                if i > 0 && take(left, 1) {
                    return true;
                }
                if walk(item, left) {
                    return true;
                }
            }
            take(left, 1)
        }
        Value::Object(map) => {
            if take(left, 1) {
                return true;
            }
            for (i, (key, item)) in map.iter().enumerate() {
                if i > 0 && take(left, 1) {
                    return true;
                }
                if take(left, key.len().saturating_add(3)) || walk(item, left) {
                    return true;
                }
            }
            take(left, 1)
        }
    }
}
