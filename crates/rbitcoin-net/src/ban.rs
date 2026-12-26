//! Manual ban list behind Core's `setban` / `listbanned` / `clearbanned`.
//!
//! An entry is an IPv4 or IPv6 subnet, or one onion / I2P identity, with an
//! expiry. Only manual bans live here: automatic discouragement for
//! misbehavior is a separate in-memory set on [`crate::PeerHub`], and only
//! manual bans are written to the ban file. A manual ban matches loopback
//! too, as in Core, so an operator can ban a local peer; discouragement
//! never records loopback. An overlay-identity entry matches outbound
//! dials and live outbound sessions to that identity; an inbound overlay
//! connection arrives through the local proxy and is seen as loopback, so
//! no overlay entry can match it at accept.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

/// Core's default manual ban length when `setban` passes no `bantime`.
pub const DEFAULT_BAN_SECS: u64 = 24 * 60 * 60;
/// Widest IPv4 prefix a manual ban may name. Anything broader is refused.
pub const MIN_V4_PREFIX: u8 = 8;
/// Widest IPv6 prefix a manual ban may name. Anything broader is refused.
pub const MIN_V6_PREFIX: u8 = 16;

/// What one manual ban names: a subnet, or one overlay identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BanTarget {
    V4 { addr: Ipv4Addr, prefix: u8 },
    V6 { addr: Ipv6Addr, prefix: u8 },
    Onion([u8; 32]),
    I2p([u8; 32]),
}

impl fmt::Display for BanTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 { addr, prefix } => write!(f, "{addr}/{prefix}"),
            Self::V6 { addr, prefix } => write!(f, "{addr}/{prefix}"),
            Self::Onion(pk) => write!(f, "{}.onion", crate::netaddr::encode_onion_name(pk)),
            Self::I2p(dest) => write!(
                f,
                "{}{}",
                crate::netaddr::encode_i2p_name(dest),
                crate::netaddr::I2P_SUFFIX
            ),
        }
    }
}

impl BanTarget {
    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        match (self, ip.to_canonical()) {
            (Self::V4 { addr, prefix }, IpAddr::V4(v4)) => {
                let mask = v4_mask(*prefix);
                u32::from(*addr) & mask == u32::from(v4) & mask
            }
            (Self::V6 { addr, prefix }, IpAddr::V6(v6)) => {
                let mask = v6_mask(*prefix);
                u128::from(*addr) & mask == u128::from(v6) & mask
            }
            _ => false,
        }
    }

    pub fn matches_net(&self, net: crate::NetAddr) -> bool {
        match net {
            crate::NetAddr::Ip(sock) => self.matches_ip(sock.ip()),
            crate::NetAddr::Cjdns { ip, .. } => self.matches_ip(IpAddr::V6(ip)),
            crate::NetAddr::Onion { pk, .. } => *self == Self::Onion(pk),
            crate::NetAddr::I2p { dest, .. } => *self == Self::I2p(dest),
            crate::NetAddr::Name { .. } => false,
        }
    }
}

fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix.min(32)))
    }
}

fn v6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix.min(128)))
    }
}

/// Why a `setban` target string did not parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BanParseError {
    /// Not an IP, subnet, onion, or I2P identity.
    Invalid,
    /// A subnet wider than [`MIN_V4_PREFIX`] / [`MIN_V6_PREFIX`].
    TooBroad,
}

impl fmt::Display for BanParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid => write!(f, "invalid IP, subnet, or overlay identity"),
            Self::TooBroad => write!(f, "subnet prefix is too broad"),
        }
    }
}

impl std::error::Error for BanParseError {}

/// Parse a `setban` target: an IPv4/IPv6 address, a CIDR subnet, an onion
/// name (with or without `:port`), or an I2P `.b32.i2p` name. A subnet's
/// address is masked down to its network address, as in Core.
pub fn parse_ban_target(s: &str) -> Result<BanTarget, BanParseError> {
    let s = s.trim();
    if s.is_empty() {
        return Err(BanParseError::Invalid);
    }
    if let Some(target) = parse_overlay_target(s) {
        return target;
    }
    parse_subnet_target(s)
}

fn parse_overlay_target(s: &str) -> Option<Result<BanTarget, BanParseError>> {
    if let Some(idx) = s.find(".onion") {
        let rest = &s[idx + ".onion".len()..];
        if !rest.is_empty() && !rest.starts_with(':') {
            return None;
        }
        // A `:port` suffix is dropped, but only when it is a port: a
        // malformed suffix must not silently widen the ban to the
        // identity on every port.
        if let Some(port) = rest.strip_prefix(':') {
            if port.parse::<u16>().is_err() {
                return Some(Err(BanParseError::Invalid));
            }
        }
        return Some(
            crate::netaddr::decode_onion_name(&s[..idx])
                .map(BanTarget::Onion)
                .ok_or(BanParseError::Invalid),
        );
    }
    if let Some(name) = crate::netaddr::strip_i2p_suffix(s) {
        return Some(
            crate::netaddr::decode_i2p_name(name)
                .map(BanTarget::I2p)
                .ok_or(BanParseError::Invalid),
        );
    }
    let (host, port_ok) = match s.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().is_ok()),
        None => (s, true),
    };
    if let Some(name) = crate::netaddr::strip_i2p_suffix(host) {
        if !port_ok {
            return Some(Err(BanParseError::Invalid));
        }
        return Some(
            crate::netaddr::decode_i2p_name(name)
                .map(BanTarget::I2p)
                .ok_or(BanParseError::Invalid),
        );
    }
    None
}

fn parse_subnet_target(s: &str) -> Result<BanTarget, BanParseError> {
    let (ip_s, prefix_s) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };
    let ip: IpAddr = ip_s.parse().map_err(|_| BanParseError::Invalid)?;
    match ip {
        IpAddr::V4(v4) => {
            let prefix = parse_prefix(prefix_s, 32)?;
            if prefix < MIN_V4_PREFIX {
                return Err(BanParseError::TooBroad);
            }
            Ok(BanTarget::V4 {
                addr: Ipv4Addr::from(u32::from(v4) & v4_mask(prefix)),
                prefix,
            })
        }
        IpAddr::V6(v6) => {
            let prefix = parse_prefix(prefix_s, 128)?;
            if prefix < MIN_V6_PREFIX {
                return Err(BanParseError::TooBroad);
            }
            // An IPv4-mapped address (::ffff:a.b.c.d) is an IPv4 target:
            // admission canonicalizes mapped addresses to V4, so a stored
            // V6 entry would never match. Store the embedded V4 form, with
            // the prefix counted from where the V4 part starts (bit 96).
            if let Some(v4) = v6.to_ipv4_mapped() {
                if prefix <= 96 {
                    return Err(BanParseError::TooBroad);
                }
                let prefix = prefix - 96;
                if prefix < MIN_V4_PREFIX {
                    return Err(BanParseError::TooBroad);
                }
                return Ok(BanTarget::V4 {
                    addr: Ipv4Addr::from(u32::from(v4) & v4_mask(prefix)),
                    prefix,
                });
            }
            let masked = u128::from(v6) & v6_mask(prefix);
            // A subnet that covers part of the IPv4-mapped range
            // (::ffff:0:0/96) without being a mapped subnet itself can
            // be spelled with or without a mapped host address
            // (::fffe:0:0/95 and ::ffff:192.0.2.1/95 are one network).
            // Both spellings get one answer: too broad, because the
            // mapped part would canonicalize to V4 at admission and
            // never match the stored V6 entry.
            let mapped_base = u128::from(Ipv6Addr::new(0, 0, 0, 0, 0, 65535, 0, 0));
            if prefix <= 96 && mapped_base & v6_mask(prefix) == masked {
                return Err(BanParseError::TooBroad);
            }
            Ok(BanTarget::V6 {
                addr: Ipv6Addr::from(masked),
                prefix,
            })
        }
    }
}

fn parse_prefix(s: Option<&str>, full: u8) -> Result<u8, BanParseError> {
    let Some(s) = s else {
        return Ok(full);
    };
    let n: u32 = s.parse().map_err(|_| BanParseError::Invalid)?;
    u8::try_from(n)
        .ok()
        .filter(|p| *p <= full)
        .ok_or(BanParseError::Invalid)
}

/// One manual ban: its target, when it was added, and when it ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BanEntry {
    pub target: BanTarget,
    pub created: u64,
    pub banned_until: u64,
}

/// `add` named a target that is already banned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlreadyBanned;

impl fmt::Display for AlreadyBanned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IP/Subnet already banned")
    }
}

impl std::error::Error for AlreadyBanned {}

/// Why a ban-list change did not take effect.
#[derive(Debug)]
pub enum BanUpdateError {
    /// `add` named a target that is already banned.
    AlreadyBanned(AlreadyBanned),
    /// The change could not be written to the ban file. The in-memory
    /// list is left unchanged, so the caller can retry once storage
    /// recovers.
    Persist(std::io::Error),
    /// The change was written to the ban file and is in force, but
    /// syncing the file's directory failed, so a crash could still
    /// bring the previous file back. Repeating the same change retries
    /// the sync instead of failing as a duplicate.
    Unsynced(std::io::Error),
}

impl fmt::Display for BanUpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyBanned(e) => e.fmt(f),
            Self::Persist(e) => write!(f, "cannot write ban list: {e}"),
            Self::Unsynced(e) => {
                write!(f, "ban list written but its directory sync failed: {e}")
            }
        }
    }
}

impl std::error::Error for BanUpdateError {}

/// What a `remove` did.
#[derive(Debug)]
pub enum RemovedBan {
    /// The named ban was in the list and is now removed.
    Removed(BanEntry),
    /// The named ban was not in the list.
    NotBanned,
    /// The named ban was already removed by an earlier call whose
    /// write missed its directory sync; this call re-ran the write
    /// and repaired the sync.
    RepairedSync,
}

/// Which change a failed directory sync belongs to. A repeat retries
/// only its own kind: an add's pending sync does not turn a later
/// remove of the same target into a repair (the ban may since have
/// expired, and removing what is not banned is an error, as in Core).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingKind {
    Add,
    Remove,
}

/// The manual ban list, plus the ban file it is persisted to when the node
/// wired one with [`crate::PeerHub::set_ban_file`].
#[derive(Clone, Debug, Default)]
pub struct BanList {
    entries: Vec<BanEntry>,
    file: Option<PathBuf>,
    /// The wired file existed at startup but could not be read. Its
    /// contents were never loaded, so changes are refused rather than
    /// reported as saved when nothing would be persisted.
    load_failed: bool,
    /// The last write replaced the file but its directory sync failed:
    /// the change is in force and on disk, its durability unconfirmed.
    dir_sync_pending: bool,
    /// The target and kind of the change whose write missed its
    /// directory sync: repeating that change is the retry, not a
    /// duplicate (or, for a remove, not an unban of nothing).
    pending_target: Option<(BanTarget, PendingKind)>,
}

impl BanList {
    /// Load `path` (Core `banlist.json` shape) and persist later changes
    /// back to it. A missing file starts an empty list. A file that
    /// exists but cannot be read also starts empty and is left
    /// untouched, but changes are then refused: their contents were
    /// never loaded, so a change could neither be saved over the file
    /// nor honestly reported as persisted.
    pub fn set_file(&mut self, path: PathBuf, now: u64) {
        // Retry state belonged to the file being replaced: the new
        // file's directory entry is not the one that missed its sync.
        self.dir_sync_pending = false;
        self.pending_target = None;
        match load_ban_file(&path) {
            BanFileLoad::Loaded(mut entries) => {
                entries.retain(|e| e.banned_until >= now);
                dedupe_entries(&mut entries);
                self.entries = entries;
                self.file = Some(path);
                self.load_failed = false;
            }
            BanFileLoad::Missing => {
                self.entries = Vec::new();
                self.file = Some(path);
                self.load_failed = false;
            }
            BanFileLoad::Unreadable => {
                self.entries = Vec::new();
                self.file = None;
                self.load_failed = true;
            }
        }
    }

    /// Whether `target` is the add whose directory sync failed:
    /// repeating it retries the write instead of failing as a
    /// duplicate.
    pub fn pending_retry(&self, target: &BanTarget) -> bool {
        self.dir_sync_pending && self.pending_target == Some((*target, PendingKind::Add))
    }

    /// Refuse a change while the ban file could not be loaded at
    /// startup. Enforcement and listing keep working on the empty
    /// in-memory list; only changes are refused, so no caller is told
    /// a change was saved when it was not.
    fn refuse_if_unloaded(&self) -> Result<(), BanUpdateError> {
        if self.load_failed {
            return Err(BanUpdateError::Persist(std::io::Error::other(
                "banlist.json could not be read at startup; ban changes cannot be saved",
            )));
        }
        Ok(())
    }

    pub fn add(
        &mut self,
        target: BanTarget,
        created: u64,
        banned_until: u64,
    ) -> Result<BanEntry, BanUpdateError> {
        self.refuse_if_unloaded()?;
        self.sweep(created);
        // Core's `Ban` replaces a row whose ban has run out: after the
        // sweep only a row expiring exactly now can remain, and it no
        // longer counts as banned (`IsBanned` is `now < banned_until`).
        if let Some(pos) = self.entries.iter().position(|e| e.target == target) {
            let existing = self.entries[pos];
            if existing.banned_until > created && !self.pending_retry(&target) {
                return Err(BanUpdateError::AlreadyBanned(AlreadyBanned));
            }
            // A row still in force is replaced only in two cases: it
            // expires exactly now (Core's rule, below), or its own
            // write missed the directory sync — then a repeat of the
            // change is the retry that repairs durability, not a
            // duplicate, and it carries the terms just named.
            let entry = BanEntry {
                target,
                created,
                banned_until,
            };
            let backup = self.entries.clone();
            self.entries[pos] = entry;
            self.persist_change(backup, created, Some((target, PendingKind::Add)))?;
            return Ok(entry);
        }
        let entry = BanEntry {
            target,
            created,
            banned_until,
        };
        let backup = self.entries.clone();
        self.entries.push(entry);
        self.persist_change(backup, created, Some((target, PendingKind::Add)))?;
        Ok(entry)
    }

    pub fn remove(&mut self, target: BanTarget, now: u64) -> Result<RemovedBan, BanUpdateError> {
        self.refuse_if_unloaded()?;
        self.sweep(now);
        let Some(pos) = self.entries.iter().position(|e| e.target == target) else {
            // A repeated remove whose first write only missed its
            // directory sync re-runs the write, as in `add`: the
            // removal itself already happened, so a repaired retry
            // is a success of its own kind, not "not banned". Only
            // that remove's own target retries: a pending sync from
            // any other change — an add included — proves nothing
            // about this target.
            if self.pending_target == Some((target, PendingKind::Remove)) {
                self.retry_save(now)?;
                return Ok(RemovedBan::RepairedSync);
            }
            return Ok(RemovedBan::NotBanned);
        };
        let backup = self.entries.clone();
        let entry = self.entries.remove(pos);
        self.persist_change(backup, now, Some((target, PendingKind::Remove)))?;
        Ok(RemovedBan::Removed(entry))
    }

    pub fn clear(&mut self, now: u64) -> Result<usize, BanUpdateError> {
        self.refuse_if_unloaded()?;
        let n = self.entries.len();
        if n == 0 && self.file.is_none() {
            return Ok(0);
        }
        // With a file wired, the empty list is persisted even when
        // memory is already empty: rows the load dropped as expired
        // are still on disk, and a clear must not leave them there to
        // revive under a corrected clock.
        let backup = std::mem::take(&mut self.entries);
        self.persist_change(backup, now, None)?;
        Ok(n)
    }

    /// Whether the list holds no row at all, expired rows included:
    /// a cheap guard for callers that only need the rows when a ban
    /// could match.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn list(&mut self, now: u64) -> Vec<BanEntry> {
        self.sweep(now);
        let mut out = self.entries.clone();
        out.sort_by_key(|e| (e.created, e.banned_until));
        out
    }

    pub fn is_banned_ip(&mut self, ip: IpAddr, now: u64) -> bool {
        // The sweep is in-memory only: admission checks run on the
        // connection paths and must not wait on a file write. The next
        // change rewrites the whole file anyway.
        self.sweep(now);
        // Core's IsBanned matches only while banned_until > now: a row
        // expiring exactly now is still listed but no longer enforced.
        self.entries
            .iter()
            .any(|e| e.banned_until > now && e.target.matches_ip(ip))
    }

    pub fn is_banned_net(&mut self, net: crate::NetAddr, now: u64) -> bool {
        self.sweep(now);
        self.entries
            .iter()
            .any(|e| e.banned_until > now && e.target.matches_net(net))
    }

    fn sweep(&mut self, now: u64) -> bool {
        let before = self.entries.len();
        // Core's SweepBanned drops a row only once now > banned_until.
        self.entries.retain(|e| e.banned_until >= now);
        self.entries.len() != before
    }

    fn save(&self, now: u64) -> Result<(), WriteFail> {
        let Some(path) = &self.file else {
            return Ok(());
        };
        write_ban_file(path, &self.entries, now)
    }

    /// Run the file write for a change already applied to `entries`.
    /// `backup` is the pre-change list: a write that fails before the
    /// rename restores it (the change did not happen), while a failed
    /// directory sync after the rename keeps the change — the file
    /// already shows it — and reports [`BanUpdateError::Unsynced`].
    fn persist(&mut self, backup: Vec<BanEntry>, now: u64) -> Result<(), BanUpdateError> {
        match self.save(now) {
            Ok(()) => {
                self.dir_sync_pending = false;
                self.pending_target = None;
                Ok(())
            }
            Err(WriteFail::Unsynced(e)) => {
                self.dir_sync_pending = true;
                Err(BanUpdateError::Unsynced(e))
            }
            Err(WriteFail::Io(e)) => {
                self.entries = backup;
                Err(BanUpdateError::Persist(e))
            }
        }
    }

    /// `persist` for a targeted change: an unsynced write names its
    /// target as the one a repeat of the change may retry. A clear
    /// passes no target: its repeat is a fresh write anyway.
    fn persist_change(
        &mut self,
        backup: Vec<BanEntry>,
        now: u64,
        target: Option<(BanTarget, PendingKind)>,
    ) -> Result<(), BanUpdateError> {
        let res = self.persist(backup, now);
        if matches!(res, Err(BanUpdateError::Unsynced(_))) {
            self.pending_target = target;
        }
        res
    }

    /// Re-run the file write after a directory-sync failure, when a
    /// repeated command names the state the failed write already
    /// reached: the retry repairs durability instead of reporting the
    /// change as a duplicate.
    fn retry_save(&mut self, now: u64) -> Result<(), BanUpdateError> {
        match self.save(now) {
            Ok(()) => {
                self.dir_sync_pending = false;
                self.pending_target = None;
                Ok(())
            }
            Err(WriteFail::Unsynced(e)) => Err(BanUpdateError::Unsynced(e)),
            Err(WriteFail::Io(e)) => Err(BanUpdateError::Persist(e)),
        }
    }
}

/// How writing the ban file failed. `Io` means the update did not
/// reach the file. `Unsynced` means the rename landed — the file
/// already shows the update — but syncing its directory failed, so a
/// crash could still bring the previous file back.
enum WriteFail {
    Io(std::io::Error),
    Unsynced(std::io::Error),
}

fn write_ban_file(path: &std::path::Path, entries: &[BanEntry], now: u64) -> Result<(), WriteFail> {
    let rows: Vec<serde_json::Value> = entries
        .iter()
        .map(|e| {
            serde_json::json!({
                "version": 1,
                "address": e.target.to_string(),
                "ban_created": e.created,
                "banned_until": e.banned_until,
                "ban_duration": e.banned_until.saturating_sub(e.created),
                "time_remaining": e.banned_until.saturating_sub(now),
                "ban_reason": "manually added",
            })
        })
        .collect();
    let body = serde_json::json!({ "banned_nets": rows }).to_string();
    let tmp = path.with_extension("json.new");
    {
        use rbitcoin_store::durability::Durable as _;
        use std::io::Write as _;
        let mut f = std::fs::File::create(&tmp).map_err(WriteFail::Io)?;
        f.write_all(body.as_bytes()).map_err(WriteFail::Io)?;
        // A crash after the rename must not leave an empty banlist.json:
        // the temp file's bytes are on disk before it becomes the file.
        f.durable_sync_all().map_err(WriteFail::Io)?;
    }
    std::fs::rename(&tmp, path).map_err(WriteFail::Io)?;
    // The rename is a directory change: sync the parent directory so a
    // power loss cannot drop it and resurrect the previous list (or no
    // list). The rename has already landed, so a failure here cannot
    // roll anything back: it is reported as `Unsynced`, distinct from
    // a write that never reached the file.
    if let Some(parent) = path.parent() {
        // A bare filename has an empty parent: its directory is the
        // working directory, which needs the sync just the same.
        let dir = if parent.as_os_str().is_empty() {
            std::path::Path::new(".")
        } else {
            parent
        };
        rbitcoin_store::file::fsync_parent_dir(dir).map_err(WriteFail::Unsynced)?;
    }
    Ok(())
}

enum BanFileLoad {
    Loaded(Vec<BanEntry>),
    /// No file yet: first use.
    Missing,
    /// The file exists but could not be read.
    Unreadable,
}

fn load_ban_file(path: &std::path::Path) -> BanFileLoad {
    let body = match std::fs::read_to_string(path) {
        Ok(body) => body,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return BanFileLoad::Missing,
        Err(e) => {
            rbitcoin_log::warn!(
                "banlist: read {}: {e}; bans will not persist",
                path.display()
            );
            return BanFileLoad::Unreadable;
        }
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) else {
        rbitcoin_log::warn!(
            "banlist: {} is not valid JSON; starting empty",
            path.display()
        );
        return BanFileLoad::Loaded(Vec::new());
    };
    let Some(rows) = v.get("banned_nets").and_then(|r| r.as_array()) else {
        return BanFileLoad::Loaded(Vec::new());
    };
    BanFileLoad::Loaded(rows.iter().filter_map(ban_entry_from_json).collect())
}

/// One row per target. Loading normalizes each row's address, so two
/// spellings of one target (`192.0.2.1/32`, `::ffff:192.0.2.1/128`)
/// would otherwise load as duplicates a single removal cannot clear.
/// The row with the latest expiry wins.
fn dedupe_entries(entries: &mut Vec<BanEntry>) {
    let mut out: Vec<BanEntry> = Vec::with_capacity(entries.len());
    for e in entries.drain(..) {
        match out.iter_mut().find(|o| o.target == e.target) {
            Some(o) if e.banned_until > o.banned_until => *o = e,
            Some(_) => {}
            None => out.push(e),
        }
    }
    *entries = out;
}

fn ban_entry_from_json(row: &serde_json::Value) -> Option<BanEntry> {
    let target = parse_ban_target(row.get("address")?.as_str()?).ok()?;
    Some(BanEntry {
        target,
        created: row.get("ban_created")?.as_u64()?,
        banned_until: row.get("banned_until")?.as_u64()?,
    })
}
