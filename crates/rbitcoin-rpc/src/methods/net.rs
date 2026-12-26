use super::*;
use serde_json::{json, Value};

pub fn getnettotals(ctx: &RpcContext) -> Value {
    let bytes = ctx.peers.byte_totals();
    let timemillis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    json!({
        "totalbytesrecv": bytes.recv,
        "totalbytessent": bytes.sent,
        "timemillis": timemillis,
        "uploadtarget": {
            "timeframe": 86400,
            "target": 0,
            "target_reached": false,
            "serve_historical_blocks": true,
            "bytes_left_in_cycle": 0,
            "time_left_in_cycle": 0,
        },
    })
}

/// Refill and stale-tip pass counts. Not an operator method: `help` omits it.
#[doc(hidden)]
pub fn outbound_pass(ctx: &RpcContext) -> Value {
    let counts = ctx.peers.outbound_pass_counts();
    json!({
        "skipped_pinned": counts.skipped_pinned,
        "not_stagnant": counts.not_stagnant,
        "skipped_seeds_off": counts.skipped_seeds_off,
        "rotated": counts.rotated,
        "no_spare": counts.no_spare,
    })
}

pub fn getpeerinfo(ctx: &RpcContext) -> Value {
    let rows: Vec<Value> = ctx
        .peers
        .snapshot()
        .into_iter()
        .map(|p| peerinfo_json(&ctx.chain, p))
        .collect();
    json!(rows)
}

#[doc(hidden)]
pub fn peer_header_height(
    chain: &rbitcoin_net::ChainHub,
    hash: &bitcoin::BlockHash,
) -> Option<i64> {
    chain.header_height(hash).map(i64::from)
}

#[doc(hidden)]
pub fn peer_block_connected(chain: &rbitcoin_net::ChainHub, hash: &bitcoin::BlockHash) -> bool {
    chain.is_connected(hash)
}

#[doc(hidden)]
pub fn outbound_median_time_offset(rows: &[rbitcoin_net::PeerInfo]) -> i64 {
    rbitcoin_net::outbound_time_offset(rows)
}

pub fn peerinfo_json(chain: &rbitcoin_net::ChainHub, p: rbitcoin_net::PeerInfo) -> Value {
    let mut recv = serde_json::Map::new();
    for (k, v) in p.bytesrecv_per_msg {
        recv.insert(k, json!(v));
    }
    let mut sent = serde_json::Map::new();
    for (k, v) in p.bytessent_per_msg {
        sent.insert(k, json!(v));
    }
    let (synced_headers, synced_blocks) = match p.best_known {
        Some(h) => {
            let height = peer_header_height(chain, &h).unwrap_or(-1);
            let blocks = if peer_block_connected(chain, &h) {
                height
            } else {
                -1
            };
            (height, blocks)
        }
        None => (-1, -1),
    };
    let mut row = json!({
        "id": p.id,
        "addr": p.net.to_string(),
        "addrbind": p.addrbind.to_string(),
        "subver": p.subver,
        "inbound": p.inbound,
        "services": format!("{:016x}", p.services),
        "servicesnames": services_names(p.services),
        "version": p.version,
        "startingheight": p.startingheight,
        "lastsend": p.last_send,
        "lastrecv": p.last_recv,
        "conntime": p.conntime,
        "bytesrecv_per_msg": recv,
        "bytessent_per_msg": sent,
        "connection_type": p.conn_type.as_str(),
        "relaytxes": p.relay && !matches!(p.conn_type, rbitcoin_net::PeerConnType::BlockRelay),
        "transport_protocol_type": p.transport.as_str(),
        "network": p.network,
        "synced_headers": synced_headers,
        "synced_blocks": synced_blocks,
        "timeoffset": p.time_offset_secs,
        "bip152_hb_to": p.bip152_hb_to,
        "bip152_hb_from": p.bip152_hb_from,
        "last_block": p.last_block,
        "last_block_announcement": p.last_block_announcement,
        "last_transaction": p.last_transaction,
        "minfeefilter": sat_btc_json(p.minfeefilter_sat_kvb as i64),
        "bytesrecv": p.bytesrecv,
        "bytessent": p.bytessent,
        "last_inv_sequence": p.last_inv_sequence,
        "inv_to_send": p.inv_to_send,
        "addr_processed": p.addr_processed,
        "addr_rate_limited": p.addr_rate_limited,
        "inflight": p.inflight,
        "permissions": p.permissions,
    });
    if let Some(v) = p.pingtime {
        row["pingtime"] = json!(v);
    }
    if let Some(v) = p.minping {
        row["minping"] = json!(v);
    }
    if let Some(v) = p.pingwait {
        row["pingwait"] = json!(v);
    }
    if let Some(asn) = p.mapped_as {
        row["mapped_as"] = json!(asn);
    }
    row
}

pub fn ping(ctx: &RpcContext) -> Result<Value, Value> {
    ctx.peers.queue_pings();
    Ok(Value::Null)
}

pub fn services_names(bits: u64) -> Vec<&'static str> {
    let mut n = Vec::new();
    if bits & 1 != 0 {
        n.push("NETWORK");
    }
    if bits & 8 != 0 {
        n.push("WITNESS");
    }
    if bits & 64 != 0 {
        n.push("COMPACT_FILTERS");
    }
    if bits & 0x400 != 0 {
        n.push("NETWORK_LIMITED");
    }
    if bits & 0x800 != 0 {
        n.push("P2P_V2");
    }
    n
}

pub fn addnode(ctx: &RpcContext, params: &RpcParams) -> Result<Value, Value> {
    let node = params.req_str(0, "node")?;
    let cmd = params.req_str(1, "command")?;
    let _v2 = params.opt_bool(2, "v2transport")?;
    let ready = ctx.peers.dial_ready().map_err(|e| rpc_error(ERR_MISC, e))?;
    if node.trim().is_empty() {
        return Err(rpc_error(
            ERR_INVALID_PARAMETER,
            "Error: Node address cannot be empty",
        ));
    }
    ready
        .addnode_host(node, cmd, ctx.network.default_p2p_port())
        .map_err(|e| rpc_error(ERR_MISC, e))?;
    Ok(Value::Null)
}

pub fn disconnectnode(ctx: &RpcContext, params: &RpcParams) -> Result<Value, Value> {
    params.reject_unknown(&["address", "nodeid"])?;
    let hub = &ctx.peers;
    // A peer already leaving keeps its row until its session returns, but
    // getpeerinfo no longer lists it. Miss it here too.
    let listed = hub.snapshot();
    let not_found = || {
        rpc_error(
            ERR_CLIENT_NODE_NOT_CONNECTED,
            "Node not found in connected nodes",
        )
    };
    if let Some(id) = params.opt_u64(1, "nodeid")? {
        if !listed.iter().any(|p| p.id == id) || !hub.disconnect_id(id) {
            return Err(not_found());
        }
        return Ok(Value::Null);
    }
    if let Some(a) = params.get(0, "address").and_then(|v| v.as_str()) {
        let addr = match rbitcoin_net::parse_peer_net(a) {
            Ok(addr) => addr,
            Err(e) => listed
                .iter()
                .map(|p| p.net)
                .find(|net| net.to_string().eq_ignore_ascii_case(a))
                .ok_or_else(|| rpc_error(ERR_INVALID_PARAMS, e.to_string()))?,
        };
        if !listed.iter().any(|p| p.net == addr) || !hub.disconnect_net(addr) {
            return Err(not_found());
        }
        return Ok(Value::Null);
    }
    Err(rpc_error(ERR_INVALID_PARAMS, "address or nodeid required"))
}

/// The end of an absolute `setban add`: the named timestamp itself,
/// with a timestamp in the past refused. (A missing bantime names 0,
/// which is always in the past.) Relative bantimes never reach here:
/// `ban_add_relative` measures them under the ban lock.
fn ban_until(now: u64, bantime: Option<i64>) -> Result<u64, Value> {
    let t = bantime.unwrap_or(0);
    if t < 0 || (t as u64) < now {
        return Err(rpc_error(
            ERR_INVALID_PARAMETER,
            "Error: Absolute timestamp is in the past",
        ));
    }
    Ok(t as u64)
}

/// Map a ban-list update failure to its RPC error: a duplicate `add` is
/// Core's -23; a ban file write failure is a plain misc error, and the
/// in-memory list is unchanged so the caller can retry. A directory
/// sync failure is also a misc error, but there the change did apply:
/// the message says so, and repeating the command retries the sync.
fn ban_update_error(e: rbitcoin_net::ban::BanUpdateError) -> Value {
    match e {
        rbitcoin_net::ban::BanUpdateError::AlreadyBanned(_) => {
            rpc_error(ERR_ALREADY_BANNED, "Error: IP/Subnet already banned")
        }
        rbitcoin_net::ban::BanUpdateError::Persist(e) => {
            rpc_error(ERR_MISC, format!("Error: Failed to write ban list: {e}"))
        }
        rbitcoin_net::ban::BanUpdateError::Unsynced(e) => rpc_error(
            ERR_MISC,
            format!("Error: Ban list written but its directory could not be synced: {e}"),
        ),
    }
}

pub fn setban(ctx: &RpcContext, params: &RpcParams) -> Result<Value, Value> {
    params.reject_unknown(&["subnet", "command", "bantime", "absolute"])?;
    let hub = &ctx.peers;
    let subnet = params.req_str(0, "subnet")?;
    let command = params.req_str(1, "command")?;
    let target = rbitcoin_net::parse_ban_target(subnet).map_err(|e| match e {
        rbitcoin_net::BanParseError::TooBroad => rpc_error(
            ERR_INVALID_PARAMETER,
            format!("Subnet is too broad: {subnet}"),
        ),
        rbitcoin_net::BanParseError::Invalid => {
            rpc_error(ERR_INVALID_IP_OR_SUBNET, "Error: Invalid IP/Subnet")
        }
    })?;
    match command {
        "add" => {
            // Core checks the ban list before the bantime: an exact
            // entry, or — for a bare host with no `/` — any subnet
            // covering it (`IsBanned(CNetAddr)`), is already banned. A
            // slashed target is an exact-key add even under a covering
            // subnet. Only a row still in force counts: a row expiring
            // exactly now is listed but no longer banned, and the add
            // below replaces it. `ban_add` re-checks coverage under the
            // ban lock, so these reads only keep Core's error order.
            let bare_host = !subnet.contains('/');
            let covered = bare_host
                && match &target {
                    rbitcoin_net::BanTarget::V4 { addr, .. } => {
                        hub.ip_banned(std::net::IpAddr::V4(*addr))
                    }
                    rbitcoin_net::BanTarget::V6 { addr, .. } => {
                        hub.ip_banned(std::net::IpAddr::V6(*addr))
                    }
                    _ => false,
                };
            let now = hub.now_secs();
            if covered
                || hub
                    .ban_list()
                    .1
                    .iter()
                    .any(|e| e.target == target && e.banned_until > now)
            {
                // A repeat of the very change whose directory sync
                // failed is not a duplicate: let it reach `ban_add`,
                // which retries the write.
                if !hub.ban_pending_retry(target) {
                    return Err(rpc_error(
                        ERR_ALREADY_BANNED,
                        "Error: IP/Subnet already banned",
                    ));
                }
            }
            let bantime = params.opt_i64(2, "bantime")?;
            let absolute = params.opt_bool(3, "absolute")?.unwrap_or(false);
            if absolute {
                // The past check and the timestamp both use this
                // sample; an absolute ban equal to now is stored.
                let until = ban_until(hub.now_secs(), bantime)?;
                hub.ban_add(target, until, bare_host)
                    .map_err(ban_update_error)?;
            } else {
                // A relative ban is measured from the moment the add
                // takes the ban lock, so it cannot be born expired
                // while waiting on an update ahead of it. A missing,
                // zero or negative bantime is the 24-hour default.
                let secs = match bantime {
                    Some(t) if t > 0 => t as u64,
                    _ => rbitcoin_net::ban::DEFAULT_BAN_SECS,
                };
                hub.ban_add_relative(target, secs, bare_host)
                    .map_err(ban_update_error)?;
            }
            Ok(Value::Null)
        }
        "remove" => {
            match hub.ban_remove(target).map_err(ban_update_error)? {
                // A repeated remove that repaired a pending directory
                // sync reports success: the removal it repeats had
                // already taken effect.
                rbitcoin_net::ban::RemovedBan::Removed(_)
                | rbitcoin_net::ban::RemovedBan::RepairedSync => Ok(Value::Null),
                rbitcoin_net::ban::RemovedBan::NotBanned => Err(rpc_error(
                    ERR_INVALID_IP_OR_SUBNET,
                    "Error: Unban failed. Requested address/subnet was not previously manually banned.",
                )),
            }
        }
        _ => Err(rpc_error(ERR_MISC, method_help("setban"))),
    }
}

pub fn listbanned(ctx: &RpcContext) -> Value {
    let hub = &ctx.peers;
    // `time_remaining` is computed against the same clock sample the
    // list itself was swept with, not a second read.
    let (now, entries) = hub.ban_list();
    let rows: Vec<Value> = entries
        .into_iter()
        .map(|e| {
            json!({
                "address": e.target.to_string(),
                "ban_created": e.created,
                "banned_until": e.banned_until,
                "ban_duration": e.banned_until.saturating_sub(e.created),
                "time_remaining": e.banned_until.saturating_sub(now),
                "ban_reason": "manually added",
            })
        })
        .collect();
    json!(rows)
}

pub fn clearbanned(ctx: &RpcContext) -> Result<Value, Value> {
    ctx.peers.ban_clear().map_err(ban_update_error)?;
    Ok(Value::Null)
}

/// Core `getblockfrompeer "blockhash" peer_id`: ask one peer for a block
/// whose header we have. Returns `{}` once the ask is queued (or, for an
/// in-window `--prune-seqsigwit` height, once its pin is durable); a body
/// arrives later on the normal receive path.
///
/// Under `--prune-seqsigwit` this is how a height is pinned:
/// - already pinned: `Block already downloaded`;
/// - in the keep window: its `{height}.ssw` is pinned, no `getdata`;
/// - below the window: the body is fetched, checked against Class A, and its
///   witness kept and pinned until `unpinseqsigwit`;
/// - not on the active chain but in Class A: `-8`;
/// - header only: the body is fetched, not pinned.
///
/// `peer_id` is checked before any pin or fetch.
pub fn getblockfrompeer(ctx: &RpcContext, params: &RpcParams) -> Result<Value, Value> {
    use bitcoin::hashes::Hash;
    params.reject_unknown(&["blockhash", "peer_id"])?;
    let hash_hex = params.req_str(0, "blockhash")?;
    let peer_id: i64 = params.req_core_int(1, "peer_id")?;
    let hash = parse_hash32_display(hash_hex)?;
    if !chain::knows_header(ctx, &hash) {
        return Err(rpc_error(ERR_MISC, "Block header missing"));
    }
    let downloaded = || rpc_error(ERR_MISC, "Block already downloaded");
    let typed = bitcoin::BlockHash::from_byte_array(hash);
    let q = &ctx.query;
    if !q.prune_seqsigwit() {
        if chain::block_body_available(ctx, &hash) {
            return Err(downloaded());
        }
        return fetch_from_peer(ctx, peer_id, typed);
    }
    let height = q
        .height_of_hash(&hash)
        .map_err(|e| rpc_error(ERR_MISC, e.to_string()))?;
    let Some(height) = height.map(|h| h.0) else {
        if ctx.chain.already_have(typed) || ctx.chain.held_body(&typed).is_some() {
            return Err(downloaded());
        }
        if q.has_class_a_body(&hash)
            .map_err(|e| rpc_error(ERR_MISC, e.to_string()))?
        {
            return Err(rpc_error(
                ERR_INVALID_PARAMETER,
                "Block is not on the active chain",
            ));
        }
        return fetch_from_peer(ctx, peer_id, typed);
    };
    if q.seqsigwit_pin_contains(height) {
        return Err(downloaded());
    }
    let peer = checked_fetch_peer(ctx, peer_id)?;
    if q.pruneheight().is_none_or(|ph| height > ph.0) {
        publish_seqsigwit_pin(ctx, height, hash)?;
        return Ok(json!({}));
    }
    // One restore per hash, held by the peer last asked: asking this peer
    // again while its ask is pending queues nothing; naming another peer
    // moves the restore there once that peer takes the ask.
    let admit = ctx
        .chain
        .admit_seqsigwit_restore(
            typed,
            height,
            peer.id,
            |h, owner| {
                ctx.peers
                    .get(owner)
                    .is_some_and(|p| p.block_fetch_pending(h))
            },
            || ctx.peers.fetch_block_from(peer.id, typed),
        )
        .map_err(|e| rpc_error(ERR_MISC, e.message()))?;
    match admit {
        rbitcoin_net::chain::SeqsigwitRestoreAdmit::Pending
        | rbitcoin_net::chain::SeqsigwitRestoreAdmit::Queued => Ok(json!({})),
        rbitcoin_net::chain::SeqsigwitRestoreAdmit::Full => {
            Err(rpc_error(ERR_MISC, "Too many seqsigwit restores pending"))
        }
    }
}

fn checked_fetch_peer(
    ctx: &RpcContext,
    peer_id: i64,
) -> Result<Arc<rbitcoin_net::LivePeer>, Value> {
    let no_peer = || rpc_error(ERR_MISC, rbitcoin_net::FetchBlockError::NoPeer.message());
    let id = u64::try_from(peer_id).map_err(|_| no_peer())?;
    ctx.peers
        .fetch_peer(id)
        .map_err(|e| rpc_error(ERR_MISC, e.message()))
}

fn fetch_from_peer(
    ctx: &RpcContext,
    peer_id: i64,
    hash: bitcoin::BlockHash,
) -> Result<Value, Value> {
    let peer = checked_fetch_peer(ctx, peer_id)?;
    ctx.peers
        .fetch_block_from(peer.id, hash)
        .map_err(|e| rpc_error(ERR_MISC, e.message()))?;
    Ok(json!({}))
}

/// Publish an in-window pin where pins are published, as `unpinseqsigwit`
/// does: the confirm-write thread while IBD holds that channel, else the
/// tip-accept thread. Returns once `seqsigwit.pins` is durable.
fn publish_seqsigwit_pin(ctx: &RpcContext, height: u32, hash: [u8; 32]) -> Result<(), Value> {
    let res = match ctx.query.request_seqsigwit_pin(height, hash) {
        Err(rbitcoin_store::StoreError::Cancelled(_)) if !ctx.query.confirm_write_attached() => {
            rbitcoin_net::tip_accept::run_on_tip_accept(|| {
                ctx.query.publish_seqsigwit_pin(height, hash)
            })
        }
        other => other,
    };
    res.map_err(|e| rpc_error(ERR_MISC, e.to_string()))
}

pub fn addconnection(ctx: &RpcContext, params: &RpcParams) -> Result<Value, Value> {
    params.reject_unknown(&["address", "connection_type", "v2transport"])?;
    let hub = &ctx.peers;
    let address = params.req_str(0, "address")?;
    let typ_s = params.req_str(1, "connection_type")?;
    let _v2 = params.opt_bool(2, "v2transport")?.unwrap_or(true);
    let addr = rbitcoin_net::parse_peer_addr(address)
        .map_err(|e| rpc_error(ERR_INVALID_PARAMS, e.to_string()))?;
    let typ =
        rbitcoin_net::PeerConnType::parse(typ_s).map_err(|e| rpc_error(ERR_INVALID_PARAMS, e))?;
    hub.addconnection(addr, typ)
        .map_err(|e| rpc_error(ERR_MISC, e))?;
    Ok(json!({
        "address": address,
        "connection_type": typ.as_str(),
    }))
}

fn node_now_secs(ctx: &RpcContext) -> u64 {
    ctx.peers.now_secs()
}

/// Core `addpeeraddress` (hidden): insert into addrman + durable peers file.
pub fn addpeeraddress(ctx: &RpcContext, params: &RpcParams) -> Result<Value, Value> {
    params.reject_unknown(&["address", "port", "tried"])?;
    let address = params.req_str(0, "address")?;
    let port = params.req_u64(1, "port")?;
    let _tried = params.opt_bool(2, "tried")?;
    if port > u64::from(u16::MAX) {
        return Err(rpc_error(ERR_INVALID_PARAMS, "JSON integer out of range"));
    }
    let ip: std::net::IpAddr = address
        .parse()
        .map_err(|_| rpc_error(ERR_INVALID_PARAMETER, "Invalid IP address"))?;
    let addr = std::net::SocketAddr::new(ip, port as u16);
    let am = &ctx.addrman;
    // RAM-only: do not rewrite peers on every call (p2p_getaddr_caching fills
    // via this RPC). The node still persists addrman on shutdown / catch-up.
    // The address is its own source, as in Core, and carries the call time.
    let now = node_now_secs(ctx);
    let last_seen = now.min(u64::from(u32::MAX)) as u32;
    let net = rbitcoin_net::NetAddr::from_socket(addr);
    let added = am
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .add_learned_addr_at(net, net, last_seen, 0, now, rbitcoin_net::MAX_ADDR_MAN);
    Ok(json!({ "success": added }))
}

/// Core `getnodeaddresses`: sample from addrman (`count=0` → all).
pub fn getnodeaddresses(ctx: &RpcContext, params: &RpcParams) -> Result<Value, Value> {
    params.reject_unknown(&["count", "network"])?;
    let count_raw = params.get(0, "count");
    let count: u64 = match count_raw {
        None | Some(Value::Null) => 1,
        Some(v) => {
            let n = json_i64(v)
                .ok_or_else(|| rpc_error(ERR_INVALID_PARAMS, "count must be an integer"))?;
            if n < 0 {
                return Err(rpc_error(
                    ERR_INVALID_PARAMETER,
                    "Address count out of range",
                ));
            }
            n as u64
        }
    };
    let network = params.opt_str(1, "network")?;
    if let Some(want) = network {
        if !matches!(want, "ipv4" | "ipv6" | "onion" | "i2p" | "cjdns") {
            return Err(rpc_error(
                ERR_INVALID_PARAMETER,
                format!("Network not recognized: {want}"),
            ));
        }
    }
    let now = node_now_secs(ctx);
    let mut g = ctx.addrman.lock().unwrap_or_else(|e| e.into_inner());
    let mut rows = g.entries();
    rows.retain(|e| network.is_none_or(|want| want == e.addr.network_label()));
    if count > 0 {
        let count = usize::try_from(count).unwrap_or(usize::MAX);
        sample_front(&mut rows, count, |left| {
            let mut random = [0; 8];
            getrandom::fill(&mut random).expect("CSPRNG for an address sample");
            (u64::from_ne_bytes(random) % left as u64) as usize
        });
    }
    let returned: Vec<rbitcoin_net::NetAddr> = rows.iter().map(|e| e.addr).collect();
    g.stamp_missing_seen_for(&returned, now);
    let mut out = Vec::with_capacity(rows.len());
    for e in rows {
        let net = e.addr.network_label();
        let last_seen = g.last_seen_of(&e.addr);
        out.push(json!({
            "time": rbitcoin_net::seeds::row_reply_time(last_seen, now),
            // The peer book does not store what a peer offered.
            "services": 0,
            "address": e.addr.host_str(),
            "port": e.addr.port(),
            "network": net,
        }));
    }
    Ok(Value::Array(out))
}

/// Keep `count` of `rows`, each equally likely. `draw(n)` is an index below `n`.
#[doc(hidden)]
pub fn sample_front<T>(rows: &mut Vec<T>, count: usize, mut draw: impl FnMut(usize) -> usize) {
    let count = count.min(rows.len());
    for i in 0..count {
        let pick = i + draw(rows.len() - i);
        rows.swap(i, pick);
    }
    rows.truncate(count);
}

/// Live P2P sessions (Core `getconnectioncount`). Inbound + outbound.
pub fn connection_count(ctx: &RpcContext) -> u64 {
    ctx.peers.snapshot().len() as u64
}

pub fn localaddresses_json(ctx: &RpcContext) -> Value {
    json!(ctx
        .peers
        .rpc_local_addresses()
        .into_iter()
        .map(|(address, port, score)| json!({
            "address": address,
            "port": port,
            "score": score,
        }))
        .collect::<Vec<_>>())
}

/// `getnetworkinfo.version`: Bitcoin Core 0.19.0 `CLIENT_VERSION`.
///
/// Typed clients compare this integer when they pick a response shape.
/// `bitcoincore-rpc` requires the pre-0.19 `bip9_softforks` map below
/// 190000 and then rejects our `getblockchaininfo`. This is an RPC shape
/// floor. P2P stays `protocolversion` 70016. The crate semver stays in
/// `subversion`. `--rpc-client-version` raises the reported integer for a
/// client that gates on a newer one, without changing any response shape.
pub const RPC_COMPAT_VERSION: u64 = 190_000;

/// `--rpc-client-version` / conf `rpc_client_version=`: 1 through 1000000.
pub fn parse_rpc_client_version(val: &str) -> Result<u64, String> {
    let n: u64 = val
        .parse()
        .map_err(|e| format!("rpc_client_version: {e}"))?;
    if !(1..=1_000_000).contains(&n) {
        return Err("rpc_client_version must be between 1 and 1000000".into());
    }
    Ok(n)
}

fn networks_json(ctx: &RpcContext) -> Value {
    let nets = rbitcoin_net::OnlyNet::ALL;
    let reach = {
        let book = ctx.addrman.lock().unwrap_or_else(|e| e.into_inner());
        nets.map(|net| book.reachable(net))
    };
    let proxies = ctx.peers.proxies();
    let rows: Vec<Value> = nets
        .into_iter()
        .zip(reach)
        .map(|(net, reachable)| {
            let proxy = proxies.proxy_for(net);
            json!({
                "name": net.label(),
                "limited": !reachable,
                "reachable": reachable,
                "proxy": proxy.map(|(addr, _)| addr.to_string()).unwrap_or_default(),
                "proxy_randomize_credentials": proxy.is_some_and(|(_, randomize)| randomize),
            })
        })
        .collect();
    json!(rows)
}

pub fn getnetworkinfo(ctx: &RpcContext) -> Value {
    let rows = ctx.peers.snapshot();
    let (cin, cout) = rbitcoin_net::connection_counts(&rows);
    let timeoffset = outbound_median_time_offset(&rows);
    let flags =
        rbitcoin_net::local_service_flags(ctx.query.prune_seqsigwit(), Some(ctx.peers.as_ref()));
    let svc_bits = flags.to_u64();
    json!({
        "version": ctx.client_version,
        "subversion": ctx.subversion,
        "protocolversion": 70016,
        "localservices": format!("{svc_bits:016x}"),
        "localservicesnames": services_names(svc_bits),
        "localrelay": !ctx.blocksonly,
        "timeoffset": timeoffset,
        "networkactive": true,
        "connections": cin + cout,
        "connections_in": cin,
        "connections_out": cout,
        "networks": networks_json(ctx),
        "relayfee": relay_fee_json(),
        "incrementalfee": relay_fee_json(),
        "localaddresses": localaddresses_json(ctx),
        "warnings": rpc_warnings(ctx),
    })
}
