use crate::error::ConsensusError;
use crate::params::{check_genesis_hash, ChainParams};
use bitcoin::block::Header;
use bitcoin::hashes::Hash;
use bitcoin::{CompactTarget, Target};
use rbitcoin_primitives::Height;
pub use rbitcoin_primitives::{median_time_past_times, MedianWindow};

/// Parent header facts for [`check_header`]. Copied so a height above zero can
/// use the same parent for linkage and for the work calculation.
#[derive(Clone, Copy)]
pub struct ParentHeader {
    pub hash: [u8; 32],
    pub time: u32,
    pub bits: CompactTarget,
}

/// The header that opens a difficulty period, at
/// [`ChainParams::period_first_height`]. A retarget reads its time, and with
/// BIP94 its `nBits`. BIP 54 reads its time for the period's last header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeriodFirst {
    pub time: u32,
    pub bits: CompactTarget,
}

impl PeriodFirst {
    pub fn of(header: &Header) -> Self {
        Self {
            time: header.time,
            bits: header.bits,
        }
    }
}

/// Header rules from the header bytes plus caller facts. No datadir.
///
/// `mtp_times` ends at the parent (up to 11 timestamps). `period_first` is the
/// header at [`ChainParams::period_first_height`]. `bits_at` supplies earlier
/// `nBits` for the testnet min-difficulty walk.
///
/// On success the value is that parent median, sorted once. Genesis has no
/// parent window and returns `0`.
#[allow(clippy::too_many_arguments)] // each argument is one caller fact
pub fn check_header(
    params: &ChainParams,
    height: Height,
    header: &Header,
    hash: [u8; 32],
    parent: Option<ParentHeader>,
    mtp_times: &[u32],
    period_first: Option<PeriodFirst>,
    mut bits_at: impl FnMut(u32) -> Option<CompactTarget>,
) -> Result<u32, ConsensusError> {
    let hash_bh = bitcoin::BlockHash::from_byte_array(hash);
    if height.0 == 0 {
        if !check_genesis_hash(params, hash_bh) {
            return Err(ConsensusError::BadHeader("genesis hash mismatch"));
        }
        let expected = crate::params::genesis_block(params).header.bits;
        if header.bits != expected {
            return Err(ConsensusError::BadHeader("incorrect proof of work bits"));
        }
        pow_hash_meets_target(hash, header.bits, params.pow_limit)?;
        return Ok(0);
    }

    let parent = parent.ok_or(ConsensusError::BadPrev)?;
    if parent.hash != header.prev_blockhash.to_byte_array() {
        return Err(ConsensusError::BadPrev);
    }
    let mtp = match MedianWindow::new(mtp_times) {
        Ok(times) => median_time_past_times(times),
        Err(_) => {
            crate::trust::soften_at(
                Some(height.0),
                ConsensusError::BadHeader("empty median time"),
            )?;
            0
        }
    };
    let mtp_failed = header.time <= mtp;
    if mtp_failed {
        crate::trust::soften_at(
            Some(height.0),
            ConsensusError::BadHeader("timestamp <= median-time-past"),
        )?;
    }
    check_period_times(params, height, parent.time, period_first, header)?;
    if let Err(e) = check_header_version_and_future_time(params, height, header) {
        crate::trust::soften_at(Some(height.0), e)?;
    }

    let interval = params.difficulty_adjustment_interval();
    if interval > 0
        && height.0.is_multiple_of(interval)
        && !params.no_pow_retargeting()
        && period_first.is_none()
    {
        return Err(ConsensusError::BadHeader("missing retarget first header"));
    }
    let expected = next_work_bits(
        params,
        height.0,
        parent.bits,
        parent.time,
        header.time,
        period_first,
        &mut bits_at,
    )
    .ok_or(ConsensusError::BadPrev)?;
    if header.bits != expected {
        return Err(ConsensusError::BadHeader("incorrect proof of work bits"));
    }
    pow_hash_meets_target(hash, header.bits, params.pow_limit)?;
    // A waived median comparison still returns the window it checked. `0` is
    // only the empty-window case above. Callers use this as the next cutoff.
    Ok(mtp)
}

/// Validate header linkage, MTP, difficulty bits, and proof-of-work.
/// `period_first` is the header at [`ChainParams::period_first_height`].
#[allow(clippy::too_many_arguments)] // each argument is one caller fact
pub fn validate_header_on_parent(
    params: &ChainParams,
    height: Height,
    header: &Header,
    parent_mtp: u32,
    parent_time: u32,
    period_first: Option<PeriodFirst>,
    expected_bits: CompactTarget,
    hash: [u8; 32],
) -> Result<(), ConsensusError> {
    if header.time <= parent_mtp {
        crate::trust::soften_at(
            Some(height.0),
            ConsensusError::BadHeader("timestamp <= median-time-past"),
        )?;
    }
    check_period_times(params, height, parent_time, period_first, header)?;
    if let Err(e) = check_header_version_and_future_time(params, height, header) {
        crate::trust::soften_at(Some(height.0), e)?;
    }
    if header.bits != expected_bits {
        return Err(ConsensusError::BadHeader("incorrect proof of work bits"));
    }
    pow_hash_meets_target(hash, header.bits, params.pow_limit)?;
    Ok(())
}

/// Core `MAX_TIMEWARP_TESTNET4`: with BIP94, how far before its parent a
/// period's first header may be. Block templates keep to it on every network.
pub const MAX_TIMEWARP_BIP94: u32 = 600;

/// Core `MAX_TIMEWARP_BIP54`: the same bound with BIP 54.
pub const MAX_TIMEWARP_BIP54: u32 = 2 * 60 * 60;

/// Core `ContextualCheckBlockHeader` at the two ends of a difficulty period.
/// The first header is at most [`ChainParams::max_timewarp`] seconds before
/// its parent (`time-timewarp-attack`). With BIP 54 the last header is not
/// before `period_first`, the period's first header
/// (`time-negative-interval`).
pub fn check_period_times(
    params: &ChainParams,
    height: Height,
    parent_time: u32,
    period_first: Option<PeriodFirst>,
    header: &Header,
) -> Result<(), ConsensusError> {
    if params.bip54_period_last(height.0) {
        let first =
            period_first.ok_or(ConsensusError::BadHeader("missing retarget first header"))?;
        if header.time < first.time {
            return Err(ConsensusError::BadHeader("time-negative-interval"));
        }
    }
    let interval = params.difficulty_adjustment_interval();
    if interval == 0 || !height.0.is_multiple_of(interval) {
        return Ok(());
    }
    let Some(max_timewarp) = params.max_timewarp() else {
        return Ok(());
    };
    if header.time < parent_time.saturating_sub(max_timewarp) {
        crate::trust::soften_at(
            Some(height.0),
            ConsensusError::BadHeader("time-timewarp-attack"),
        )?;
    }
    Ok(())
}

/// The target `bits` encodes, or `None` when it is zero, negative or wider
/// than 256 bits (Core `SetCompact` as `DeriveTarget` reads it).
/// [`Target::from_compact`] alone wraps an overflowing shift.
pub fn target_from_compact(bits: CompactTarget) -> Option<Target> {
    // An 8-bit exponent, then a sign bit and a 23-bit mantissa.
    let raw = bits.to_consensus();
    let (exp, sign, mantissa) = (raw >> 24, raw & 0x0080_0000, raw & 0x007f_ffff);
    let overflows = exp > 34
        || (mantissa > u32::from(u8::MAX) && exp > 33)
        || (mantissa > u32::from(u16::MAX) && exp > 32);
    if sign != 0 || overflows {
        return None;
    }
    Some(Target::from_compact(bits)).filter(|target| *target != Target::ZERO)
}

/// The hash of `header` when it meets the target its own `nBits` claim. The
/// caller still has to compare that target with the expected one.
pub fn claimed_pow_hash(header: &Header) -> Option<bitcoin::BlockHash> {
    let target = target_from_compact(header.bits)?;
    let hash = header.block_hash();
    target.is_met_by(hash).then_some(hash)
}

/// POW vs a **caller-computed** header hash (no second SHA256d).
pub fn pow_hash_meets_target(
    hash: [u8; 32],
    bits: CompactTarget,
    pow_limit: Target,
) -> Result<(), ConsensusError> {
    let target = target_from_compact(bits).ok_or(ConsensusError::InvalidPow)?;
    if target > pow_limit {
        return Err(ConsensusError::BadHeader("target above pow limit"));
    }
    if !target.is_met_by(bitcoin::BlockHash::from_byte_array(hash)) {
        return Err(ConsensusError::InvalidPow);
    }
    Ok(())
}

/// Core `MAX_FUTURE_BLOCK_TIME`: how far past the node clock a block time may be.
pub const MAX_FUTURE_BLOCK_TIME: u64 = 2 * 60 * 60;

/// Core `time-too-new`: `time` is more than [`MAX_FUTURE_BLOCK_TIME`] past `now`.
pub fn time_too_new(time: u32, now: u64) -> bool {
    u64::from(time) > now.saturating_add(MAX_FUTURE_BLOCK_TIME)
}

/// BIP34/66/65 `nVersion` floors and the 2-hour future-time cap (wall clock).
///
/// Core `ContextualCheckBlockHeader`. Assemble uses this instead of a second
/// `validate_header` (MTP walk + header rehash).
pub fn check_header_version_and_future_time(
    params: &ChainParams,
    height: Height,
    header: &Header,
) -> Result<(), ConsensusError> {
    if time_too_new(header.time, crate::clock::current_now()) {
        return Err(ConsensusError::BadHeader("timestamp too far in future"));
    }
    let ver = header.version.to_consensus();
    if (params.bip34_active_at(height.0) && ver < 2)
        || (params.bip66_active_at(height.0) && ver < 3)
        || (params.bip65_active_at(height.0) && ver < 4)
    {
        return Err(ConsensusError::BadVersion(ver));
    }
    Ok(())
}

/// Expected `nBits` for the header at `height`, from the parent and the period start.
///
/// `period_first` is the header `interval` blocks earlier when `height` is a
/// retarget boundary. `bits_at` supplies earlier `nBits` for the testnet
/// min-difficulty walk. `None` means an ancestor is missing. Median time is
/// [`median_time_past_times`], not this function.
pub fn next_work_bits(
    params: &ChainParams,
    height: u32,
    prev_bits: CompactTarget,
    prev_time: u32,
    header_time: u32,
    period_first: Option<PeriodFirst>,
    bits_at: impl FnMut(u32) -> Option<CompactTarget>,
) -> Option<CompactTarget> {
    let bits = next_work_bits_base(
        params,
        height,
        prev_bits,
        prev_time,
        header_time,
        period_first,
        bits_at,
    )?;
    Some(apply_regtest_pow_overlay(
        params,
        height,
        bits,
        prev_time,
        header_time,
    ))
}

fn next_work_bits_base(
    params: &ChainParams,
    height: u32,
    prev_bits: CompactTarget,
    prev_time: u32,
    header_time: u32,
    period_first: Option<PeriodFirst>,
    mut bits_at: impl FnMut(u32) -> Option<CompactTarget>,
) -> Option<CompactTarget> {
    if height == 0 {
        return None;
    }
    let interval = params.difficulty_adjustment_interval();
    if interval == 0 || !height.is_multiple_of(interval) {
        return min_diff_bits(
            params,
            height,
            prev_bits,
            prev_time,
            header_time,
            &mut bits_at,
        );
    }
    if params.no_pow_retargeting() {
        return Some(prev_bits);
    }
    Some(retarget_bits(params, prev_bits, prev_time, period_first?))
}

/// Core `CalculateNextWorkRequired` at a retarget height, from the parent and
/// the period's first header. With BIP94 the target scales the first header's
/// `nBits`, so a min-difficulty parent cannot lower the next period.
pub fn retarget_bits(
    params: &ChainParams,
    prev_bits: CompactTarget,
    prev_time: u32,
    first: PeriodFirst,
) -> CompactTarget {
    let base = if params.enforce_bip94 {
        first.bits
    } else {
        prev_bits
    };
    let timespan = u64::from(prev_time.saturating_sub(first.time));
    let bits = CompactTarget::from_next_work_required(base, timespan, &params.btc);
    // Integer division rounds a tiny target to zero, which no hash meets.
    match params.regtest_retarget {
        Some(r) if Target::from_compact(bits) <= r.floor => r.floor.to_compact_lossy(),
        _ => bits,
    }
}

/// Core min-difficulty rule: a block more than 2 spacings after its parent may
/// use the `pow_limit` bits.
#[doc(hidden)]
pub fn min_diff_gap(params: &ChainParams, prev_time: u32, header_time: u32) -> bool {
    let spacing = params.btc.pow_target_spacing;
    u64::from(header_time) > u64::from(prev_time).saturating_add(spacing.saturating_mul(2))
}

/// With the regtest difficulty overlay set, `bits` equal to the `pow_limit`
/// bits become the overlay unless Core would still require those bits. That is
/// the min-difficulty time gap, or a retarget boundary: regtest does not
/// retarget, so the parent bits stand, including the pow limit. Ignored unless
/// `params` is regtest. With regtest retargeting on, heights 1 through the
/// first retarget height carry the start bits and later heights keep `bits`.
/// Every next-work path must end here.
#[doc(hidden)]
pub fn apply_regtest_pow_overlay(
    params: &ChainParams,
    height: u32,
    bits: CompactTarget,
    prev_time: u32,
    header_time: u32,
) -> CompactTarget {
    if params.network != bitcoin::Network::Regtest {
        return bits;
    }
    if let Some(retarget) = params.regtest_retarget {
        let first_retarget = params.difficulty_adjustment_interval();
        return if (1..=first_retarget).contains(&height) {
            retarget.start_bits
        } else {
            bits
        };
    }
    let Some(overlay) = params.regtest_pow_bits_overlay else {
        return bits;
    };
    if height == 0 || bits != params.pow_limit.to_compact_lossy() {
        return bits;
    }
    let interval = params.difficulty_adjustment_interval();
    if interval != 0 && height.is_multiple_of(interval) {
        return bits;
    }
    if params.allow_min_difficulty_blocks() && min_diff_gap(params, prev_time, header_time) {
        return bits;
    }
    overlay
}

#[doc(hidden)]
pub fn min_diff_bits(
    params: &ChainParams,
    height: u32,
    prev_bits: CompactTarget,
    prev_time: u32,
    header_time: u32,
    bits_at: &mut impl FnMut(u32) -> Option<CompactTarget>,
) -> Option<CompactTarget> {
    if !params.allow_min_difficulty_blocks() {
        return Some(prev_bits);
    }
    let limit = params.pow_limit.to_compact_lossy();
    if min_diff_gap(params, prev_time, header_time) {
        return Some(limit);
    }
    let interval = params.difficulty_adjustment_interval();
    let mut h = height - 1;
    let mut bits = prev_bits;
    while interval > 0 && !h.is_multiple_of(interval) && bits == limit {
        if h == 0 {
            break;
        }
        h -= 1;
        bits = bits_at(h)?;
    }
    Some(bits)
}
