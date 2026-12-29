//! Compact `seqsigwit` records.
//!
//! One record per create, at any byte offset. Each input in vin order is a
//! header byte and the parts its kind names:
//!
//! ```text
//! header    kind << 3 | sequence << 1 | has_hashtype
//! sequence  0 ffffffff, 1 fffffffd, 2 fffffffe, 3 a u32 LE follows
//! kind      0  P2WPKH            sig, key
//!           4  P2SH-P2WPKH       sig, key
//!           8  P2PKH             sig, key
//!          12  taproot key spend 64-byte signature
//!          13  scriptSig pushes  count, items (at least one is a signature)
//!          14  witness           scriptSig length, scriptSig, count, items
//!          15  P2SH-P2WSH        count, items
//!          16  scriptSig only    length, bytes
//! sig       hashtype byte when has_hashtype, else SIGHASH_ALL; then r, s
//! key       the kind's low two bits are the key form:
//!           0 / 1  02 / 03 key, X follows
//!           2      04 key, X and Y follow
//!           3      reference: uleb(distance << 2 | form)
//! item      00..f7 length, bytes      fd u16 length, bytes    fe u32 length, bytes
//!           f8 CHECKMULTISIG: m << 4 | n, then n times a form byte and a key
//!           fa signature: r, s        fb signature: hashtype, r, s
//!           fc reference: uleb(distance), uleb(encoded length)
//! ```
//!
//! Counts and lengths are ULEB128. The scriptSig of a P2SH-P2WPKH or
//! P2SH-P2WSH input is the hash of its key or script, so it is not stored. A
//! DER signature is stored as r and s only when that form gives back the same
//! bytes.
//!
//! A reference counts bytes back from its own first ULEB byte to a key or
//! an item stored earlier in the same block. The target of an item reference
//! is never itself a reference; it can hold key references. So a record needs
//! at most two more reads.

use crate::error::StoreError;
use crate::store_secret::StoreSecret;
use crate::tx_table::InputRecord;
use bitcoin_hashes::{hash160, sha256, Hash as _};
use rbitcoin_primitives::{
    read_uleb128, write_uleb128, OP_CHECKMULTISIG, OP_PUSHBYTES_75, OP_PUSHDATA1, OP_PUSHDATA2,
    OP_RESERVED,
};
use std::collections::{BTreeMap, HashMap};

const SEQUENCES: [u32; 3] = [0xffff_ffff, 0xffff_fffd, 0xffff_fffe];
const SEQUENCE_STORED: u8 = 3;

const P2WPKH: u8 = 0;
const P2SH_P2WPKH: u8 = 4;
const P2PKH: u8 = 8;
const TAPROOT_KEY: u8 = 12;
const PUSHES: u8 = 13;
const WITNESS: u8 = 14;
const P2SH_P2WSH: u8 = 15;
const SCRIPT_SIG: u8 = 16;

const KEY_UNCOMPRESSED: u8 = 2;
const KEY_REF: u8 = 3;

const ITEM_MULTISIG: u8 = 0xf8;
const ITEM_SIG_ALL: u8 = 0xfa;
const ITEM_SIG: u8 = 0xfb;
const ITEM_REF: u8 = 0xfc;
const ITEM_U16: u8 = 0xfd;
const ITEM_U32: u8 = 0xfe;

const SIGHASH_ALL: u8 = 1;

/// Shorter items cost less than a reference and its lookup.
const REF_ITEM_MIN: usize = 33;
/// Referenced bytes in one record. No block's items come to this many.
const REF_BYTES_MAX: u64 = 8_000_000;

const TRUNCATED: StoreError = StoreError::Corrupt("seqsigwit truncated");
const BAD_REF: StoreError = StoreError::Corrupt("seqsigwit reference");

/// `r` and `s` of a signature that [`der`] turns back into `raw`.
fn parse_der(raw: &[u8]) -> Option<([u8; 64], u8)> {
    if !(9..=73).contains(&raw.len()) || raw[0] != 0x30 {
        return None;
    }
    let (&hashtype, body) = raw.split_last()?;
    let mut rs = [0u8; 64];
    let mut rest = &body[2..];
    for half in rs.as_chunks_mut::<32>().0 {
        let len = usize::from(*rest.get(1)?);
        let int = rest.get(2..2 + len)?;
        rest = &rest[2 + len..];
        let int = &int[usize::from(len == 33)..];
        half.get_mut(32usize.checked_sub(int.len())?..)?
            .copy_from_slice(int);
    }
    (der(&rs, hashtype) == raw).then_some((rs, hashtype))
}

fn der(rs: &[u8], hashtype: u8) -> Vec<u8> {
    let mut out = vec![0x30, 0];
    for half in rs.as_chunks::<32>().0 {
        let zeros = half.iter().take(31).take_while(|&&b| b == 0).count();
        let int = &half[zeros..];
        let sign = int[0] >= 0x80;
        out.extend_from_slice(&[2, int.len() as u8 + u8::from(sign)]);
        out.extend(sign.then_some(0));
        out.extend_from_slice(int);
    }
    out[1] = out.len() as u8 - 2;
    out.push(hashtype);
    out
}

/// Form and stored bytes of a key push.
fn parse_key(raw: &[u8]) -> Option<(u8, &[u8])> {
    match (raw.len(), raw.first()?) {
        (33, &tag @ (2 | 3)) => Some((tag - 2, &raw[1..])),
        (65, 4) => Some((KEY_UNCOMPRESSED, &raw[1..])),
        _ => None,
    }
}

fn key_push(form: u8, stored: &[u8]) -> Vec<u8> {
    let mut key = vec![form + 2];
    key.extend_from_slice(stored);
    key
}

fn key_len(form: u8) -> Result<u64, StoreError> {
    match form {
        0 | 1 => Ok(32),
        KEY_UNCOMPRESSED => Ok(64),
        _ => Err(BAD_REF),
    }
}

/// `m` and the key pushes of a bare CHECKMULTISIG script.
fn parse_multisig(script: &[u8]) -> Option<(u8, Vec<&[u8]>)> {
    let small = |op: u8| {
        (OP_RESERVED + 1..=OP_RESERVED + 15)
            .contains(&op)
            .then(|| op - OP_RESERVED)
    };
    let (rest, &[n, op]) = script.split_last_chunk::<2>()?;
    if op != OP_CHECKMULTISIG {
        return None;
    }
    let (m, n) = (small(*rest.first()?)?, small(n)?);
    let mut rest = &rest[1..];
    let mut keys = Vec::with_capacity(usize::from(n));
    for _ in 0..n {
        let len = usize::from(*rest.first()?);
        let key = rest.get(1..1 + len)?;
        parse_key(key)?;
        keys.push(key);
        rest = &rest[1 + len..];
    }
    rest.is_empty().then_some((m, keys))
}

fn write_push(item: &[u8], out: &mut Vec<u8>) {
    match item.len() {
        n if n <= usize::from(OP_PUSHBYTES_75) => out.push(n as u8),
        n @ 0..=0xff => out.extend_from_slice(&[OP_PUSHDATA1, n as u8]),
        n => {
            out.push(OP_PUSHDATA2);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
    }
    out.extend_from_slice(item);
}

/// Items of a scriptSig that [`write_push`] gives back.
fn parse_pushes(script: &[u8]) -> Option<Vec<&[u8]>> {
    let mut items = Vec::new();
    let mut rest = script;
    while let Some((&op, tail)) = rest.split_first() {
        let (len, tail) = match op {
            0..=OP_PUSHBYTES_75 => (usize::from(op), tail),
            OP_PUSHDATA1 => (usize::from(*tail.first()?), &tail[1..]),
            OP_PUSHDATA2 => {
                let (len, tail) = tail.split_first_chunk::<2>()?;
                (usize::from(u16::from_le_bytes(*len)), tail)
            }
            _ => return None,
        };
        items.push(tail.get(..len)?);
        rest = &tail[len..];
    }
    let mut again = Vec::with_capacity(script.len());
    items.iter().for_each(|item| write_push(item, &mut again));
    (again == script).then_some(items)
}

fn wpkh_script_sig(key: &[u8]) -> Vec<u8> {
    let mut out = vec![0x16, 0, 0x14];
    out.extend_from_slice(&hash160::Hash::hash(key).to_byte_array());
    out
}

fn wsh_script_sig(script: &[u8]) -> Vec<u8> {
    let mut out = vec![0x22, 0, 0x20];
    out.extend_from_slice(&sha256::Hash::hash(script).to_byte_array());
    out
}

/// Keys and items already stored for the block being encoded.
#[derive(Default)]
pub(crate) struct BlockEncoder {
    /// Bytes encoded so far. Records of a block are stored end to end, so
    /// this is also where the next one starts.
    at: u64,
    keys: HashMap<Vec<u8>, u64>,
    /// Item → where its encoding starts, and that encoding's length.
    items: HashMap<Vec<u8>, (u64, u64)>,
}

impl BlockEncoder {
    pub(crate) fn start_block(&mut self) {
        self.keys.clear();
        self.items.clear();
    }

    pub(crate) fn encode_input(
        &mut self,
        sequence: u32,
        script_sig: &[u8],
        witness: &[&[u8]],
        out: &mut Vec<u8>,
    ) {
        let head = out.len();
        out.push(0);
        let sequence_code = match SEQUENCES.iter().position(|&s| s == sequence) {
            Some(code) => code as u8,
            None => {
                out.extend_from_slice(&sequence.to_le_bytes());
                SEQUENCE_STORED
            }
        };
        // Stored positions are relative to `head` until the input is done.
        let (kind, has_hashtype) = self.encode_parts(script_sig, witness, head, out);
        out[head] = kind << 3 | sequence_code << 1 | u8::from(has_hashtype);
        self.at += (out.len() - head) as u64;
    }

    fn encode_parts(
        &mut self,
        script_sig: &[u8],
        witness: &[&[u8]],
        head: usize,
        out: &mut Vec<u8>,
    ) -> (u8, bool) {
        let pushes = if witness.is_empty() {
            parse_pushes(script_sig)
        } else {
            None
        };
        if let Some((kind, sig, key)) = single_key(script_sig, witness, pushes.as_deref()) {
            if let (Some((rs, hashtype)), Some((form, stored))) = (parse_der(sig), parse_key(key)) {
                if form != KEY_UNCOMPRESSED || kind == P2PKH {
                    let has_hashtype = hashtype != SIGHASH_ALL;
                    out.extend(has_hashtype.then_some(hashtype));
                    out.extend_from_slice(&rs);
                    return (kind + self.put_key(form, stored, head, out), has_hashtype);
                }
            }
        }
        if let Some(items) = pushes.filter(|items| items.iter().any(|i| parse_der(i).is_some())) {
            self.put_items(&items, head, out);
            return (PUSHES, false);
        }
        match witness {
            [] => {
                write_uleb128(out, script_sig.len() as u64);
                out.extend_from_slice(script_sig);
                (SCRIPT_SIG, false)
            }
            [sig] if script_sig.is_empty() && sig.len() == 64 => {
                out.extend_from_slice(sig);
                (TAPROOT_KEY, false)
            }
            [.., script] if script_sig.len() == 35 && script_sig == wsh_script_sig(script) => {
                self.put_items(witness, head, out);
                (P2SH_P2WSH, false)
            }
            _ => {
                write_uleb128(out, script_sig.len() as u64);
                out.extend_from_slice(script_sig);
                self.put_items(witness, head, out);
                (WITNESS, false)
            }
        }
    }

    fn position(&self, head: usize, out: &[u8]) -> u64 {
        self.at + (out.len() - head) as u64
    }

    /// Store a key or a reference to it. Returns the form to store.
    fn put_key(&mut self, form: u8, stored: &[u8], head: usize, out: &mut Vec<u8>) -> u8 {
        let at = self.position(head, out);
        if let Some(target) = self.keys.get(stored) {
            write_uleb128(out, (at - target) << 2 | u64::from(form));
            return KEY_REF;
        }
        self.keys.insert(stored.to_vec(), at);
        out.extend_from_slice(stored);
        form
    }

    fn put_items(&mut self, items: &[&[u8]], head: usize, out: &mut Vec<u8>) {
        write_uleb128(out, items.len() as u64);
        for item in items {
            self.put_item(item, head, out);
        }
    }

    fn put_item(&mut self, item: &[u8], head: usize, out: &mut Vec<u8>) {
        if let Some((rs, hashtype)) = parse_der(item) {
            match hashtype {
                SIGHASH_ALL => out.push(ITEM_SIG_ALL),
                _ => out.extend_from_slice(&[ITEM_SIG, hashtype]),
            }
            out.extend_from_slice(&rs);
            return;
        }
        if item.len() < REF_ITEM_MIN {
            put_plain(item, out);
            return;
        }
        if let Some(&(target, len)) = self.items.get(item) {
            out.push(ITEM_REF);
            let at = self.position(head, out);
            write_uleb128(out, at - target);
            write_uleb128(out, len);
            return;
        }
        let start = self.position(head, out);
        match parse_multisig(item) {
            Some((m, keys)) => {
                out.extend_from_slice(&[ITEM_MULTISIG, m << 4 | keys.len() as u8]);
                for key in keys {
                    let form_at = out.len();
                    out.push(0);
                    if let Some((form, stored)) = parse_key(key) {
                        out[form_at] = self.put_key(form, stored, head, out);
                    }
                }
            }
            None => put_plain(item, out),
        }
        let len = self.position(head, out) - start;
        self.items.insert(item.to_vec(), (start, len));
    }
}

fn put_plain(item: &[u8], out: &mut Vec<u8>) {
    match item.len() {
        n if n < usize::from(ITEM_MULTISIG) => out.push(n as u8),
        n if n <= usize::from(u16::MAX) => {
            out.push(ITEM_U16);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        n => {
            out.push(ITEM_U32);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
    }
    out.extend_from_slice(item);
}

/// The signature and key of an input whose script is one key's hash.
fn single_key<'a>(
    script_sig: &[u8],
    witness: &[&'a [u8]],
    pushes: Option<&[&'a [u8]]>,
) -> Option<(u8, &'a [u8], &'a [u8])> {
    match (witness, pushes) {
        (&[sig, key], _) if script_sig.is_empty() => Some((P2WPKH, sig, key)),
        (&[sig, key], _) if script_sig.len() == 23 && script_sig == wpkh_script_sig(key) => {
            Some((P2SH_P2WPKH, sig, key))
        }
        ([], Some(&[sig, key])) => Some((P2PKH, sig, key)),
        _ => None,
    }
}

/// One stored record and where its body offset is.
pub struct SeqsigwitRow<'a> {
    pub at: u64,
    pub raw: &'a [u8],
    /// 0 reads inputs to the end of the record.
    pub n_in: u32,
}

/// Reads body ranges `(offset, length)` that a batch of rows does not hold.
pub type FetchBody<'f> = &'f mut dyn FnMut(&[(u64, u64)]) -> Result<Vec<Vec<u8>>, StoreError>;

/// Decode `rows` of a body whose first record is at `body_start`. References
/// into other rows of the batch need no read.
pub(crate) fn decode_rows(
    rows: &[SeqsigwitRow<'_>],
    body_start: u64,
    secret: Option<&StoreSecret>,
    fetch: FetchBody<'_>,
) -> Result<Vec<Vec<InputRecord>>, StoreError> {
    let clear = |at: u64, raw: &[u8]| {
        let mut bytes = raw.to_vec();
        if let Some(secret) = secret {
            secret.xor_bytes(at, &mut bytes);
        }
        bytes
    };
    let mut held = Held {
        body_start,
        rows: rows.iter().map(|r| (r.at, clear(r.at, r.raw))).collect(),
        fetched: BTreeMap::new(),
    };
    let mut decoded: Vec<Option<Vec<InputRecord>>> = rows.iter().map(|_| None).collect();
    // The rows, then what they refer to, then the keys in those items.
    for round in 0..3 {
        let mut wanted = BTreeMap::new();
        for (row, slot) in rows.iter().zip(&mut decoded) {
            if slot.is_none() {
                let len = row.raw.len() as u64;
                let mut reader = Reader::new(&held, &mut wanted, row.at, len)?;
                *slot = reader.inputs(row.n_in)?;
            }
        }
        if wanted.is_empty() {
            break;
        }
        if round == 2 {
            return Err(BAD_REF);
        }
        let ranges: Vec<(u64, u64)> = wanted.into_iter().collect();
        let fetched = fetch(&ranges)?;
        if fetched.len() != ranges.len() {
            return Err(TRUNCATED);
        }
        for (&(at, len), raw) in ranges.iter().zip(fetched) {
            if raw.len() as u64 != len {
                return Err(TRUNCATED);
            }
            held.fetched.insert(at, clear(at, &raw));
        }
    }
    let decoded: Option<Vec<_>> = decoded.into_iter().collect();
    decoded.ok_or(BAD_REF)
}

/// Clear body bytes by offset.
struct Held {
    body_start: u64,
    /// Whole records. They do not overlap.
    rows: BTreeMap<u64, Vec<u8>>,
    /// Exactly the ranges asked for.
    fetched: BTreeMap<u64, Vec<u8>>,
}

impl Held {
    fn get(&self, at: u64, len: u64) -> Option<&[u8]> {
        let in_row = || {
            let (&start, row) = self.rows.range(..=at).next_back()?;
            row.get((at - start) as usize..)?.get(..len as usize)
        };
        in_row().or_else(|| self.fetched.get(&at)?.get(..len as usize))
    }
}

/// Reads clear body bytes from `at` to `end`.
struct Reader<'a, 'w> {
    held: &'a Held,
    /// Ranges [`Held`] does not have, offset → longest length.
    wanted: &'w mut BTreeMap<u64, u64>,
    raw: &'a [u8],
    at: u64,
    missing: bool,
    ref_bytes: u64,
}

impl<'a, 'w> Reader<'a, 'w> {
    fn new(
        held: &'a Held,
        wanted: &'w mut BTreeMap<u64, u64>,
        at: u64,
        len: u64,
    ) -> Result<Self, StoreError> {
        Ok(Self {
            raw: held.get(at, len).ok_or(TRUNCATED)?,
            held,
            wanted,
            at,
            missing: false,
            ref_bytes: 0,
        })
    }

    fn take(&mut self, len: u64) -> Result<&'a [u8], StoreError> {
        let len = usize::try_from(len).map_err(|_| TRUNCATED)?;
        let (got, rest) = self.raw.split_at_checked(len).ok_or(TRUNCATED)?;
        self.raw = rest;
        self.at += len as u64;
        Ok(got)
    }

    fn byte(&mut self) -> Result<u8, StoreError> {
        Ok(self.take(1)?[0])
    }

    fn uleb(&mut self) -> Result<u64, StoreError> {
        let (value, n) = read_uleb128(self.raw).map_err(|_| TRUNCATED)?;
        self.take(n as u64)?;
        Ok(value)
    }

    /// `len` bytes that start `distance` before `from`. `None` when they are
    /// not held yet; the row is decoded again once they are.
    fn earlier(
        &mut self,
        from: u64,
        distance: u64,
        len: u64,
    ) -> Result<Option<&'a [u8]>, StoreError> {
        self.ref_bytes = self.ref_bytes.saturating_add(len);
        if len == 0 || distance < len || self.ref_bytes > REF_BYTES_MAX {
            return Err(BAD_REF);
        }
        let at = from.checked_sub(distance);
        let at = at.filter(|&at| at >= self.held.body_start);
        let at = at.ok_or(BAD_REF)?;
        let got = self.held.get(at, len);
        if got.is_none() {
            self.missing = true;
            let want = self.wanted.entry(at).or_default();
            *want = len.max(*want);
        }
        Ok(got)
    }

    fn inputs(&mut self, n_in: u32) -> Result<Option<Vec<InputRecord>>, StoreError> {
        let mut inputs = Vec::new();
        while !self.raw.is_empty() {
            inputs.push(self.input()?);
        }
        if inputs.is_empty() || (n_in != 0 && inputs.len() != n_in as usize) {
            return Err(StoreError::Corrupt("seqsigwit input count"));
        }
        Ok((!self.missing).then_some(inputs))
    }

    fn input(&mut self) -> Result<InputRecord, StoreError> {
        let header = self.byte()?;
        let sequence = match SEQUENCES.get(usize::from(header >> 1 & 3)) {
            Some(&sequence) => sequence,
            None => {
                let mut le = [0u8; 4];
                le.copy_from_slice(self.take(4)?);
                u32::from_le_bytes(le)
            }
        };
        let has_hashtype = header & 1 != 0;
        let (script_sig, witness) = match header >> 3 {
            kind @ 0..TAPROOT_KEY => {
                let hashtype = if has_hashtype {
                    self.byte()?
                } else {
                    SIGHASH_ALL
                };
                let sig = der(self.take(64)?, hashtype);
                let key = self.key(kind & 3)?;
                match kind & !3 {
                    P2WPKH => (Vec::new(), vec![sig, key]),
                    P2SH_P2WPKH => (wpkh_script_sig(&key), vec![sig, key]),
                    _ => (pushes_script_sig(&[sig, key]), Vec::new()),
                }
            }
            _ if has_hashtype => return Err(StoreError::Corrupt("seqsigwit kind")),
            TAPROOT_KEY => (Vec::new(), vec![self.take(64)?.to_vec()]),
            PUSHES => (pushes_script_sig(&self.items()?), Vec::new()),
            WITNESS => {
                let len = self.uleb()?;
                (self.take(len)?.to_vec(), self.items()?)
            }
            P2SH_P2WSH => {
                let items = self.items()?;
                let script = items.last().ok_or(TRUNCATED)?;
                (wsh_script_sig(script), items)
            }
            SCRIPT_SIG => {
                let len = self.uleb()?;
                (self.take(len)?.to_vec(), Vec::new())
            }
            _ => return Err(StoreError::Corrupt("seqsigwit kind")),
        };
        Ok(InputRecord::unstamped(
            [0; 32], sequence, script_sig, witness,
        ))
    }

    /// A key push. The push holds no key while a reference is missing.
    fn key(&mut self, form: u8) -> Result<Vec<u8>, StoreError> {
        if form != KEY_REF {
            return Ok(key_push(form, self.take(key_len(form)?)?));
        }
        let from = self.at;
        let value = self.uleb()?;
        let form = (value & 3) as u8;
        let stored = self.earlier(from, value >> 2, key_len(form)?)?;
        Ok(key_push(form, stored.unwrap_or_default()))
    }

    fn items(&mut self) -> Result<Vec<Vec<u8>>, StoreError> {
        let n = self.uleb()?;
        let mut items = Vec::new();
        for _ in 0..n {
            items.push(self.item()?);
        }
        Ok(items)
    }

    fn item(&mut self) -> Result<Vec<u8>, StoreError> {
        if self.raw.first() != Some(&ITEM_REF) {
            return self.stored_item();
        }
        self.byte()?;
        let from = self.at;
        let (distance, len) = (self.uleb()?, self.uleb()?);
        let Some(raw) = self.earlier(from, distance, len)? else {
            return Ok(Vec::new());
        };
        // Read the target in place, then come back.
        let back = (self.raw, self.at);
        (self.raw, self.at) = (raw, from - distance);
        let item = self.stored_item()?;
        let whole = self.raw.is_empty();
        (self.raw, self.at) = back;
        if whole {
            Ok(item)
        } else {
            Err(BAD_REF)
        }
    }

    fn stored_item(&mut self) -> Result<Vec<u8>, StoreError> {
        let len = match self.byte()? {
            ITEM_MULTISIG => {
                let mn = self.byte()?;
                let (m, n) = (mn >> 4, mn & 15);
                if m == 0 || n == 0 {
                    return Err(StoreError::Corrupt("seqsigwit item"));
                }
                let mut script = vec![OP_RESERVED + m];
                for _ in 0..n {
                    let form = self.byte()?;
                    write_push(&self.key(form)?, &mut script);
                }
                script.extend_from_slice(&[OP_RESERVED + n, OP_CHECKMULTISIG]);
                return Ok(script);
            }
            ITEM_SIG_ALL => return Ok(der(self.take(64)?, SIGHASH_ALL)),
            ITEM_SIG => {
                let hashtype = self.byte()?;
                return Ok(der(self.take(64)?, hashtype));
            }
            ITEM_U16 => {
                let le = self.take(2)?;
                u64::from(u16::from_le_bytes([le[0], le[1]]))
            }
            ITEM_U32 => {
                let le = self.take(4)?;
                u64::from(u32::from_le_bytes([le[0], le[1], le[2], le[3]]))
            }
            n if n < ITEM_MULTISIG => u64::from(n),
            _ => return Err(StoreError::Corrupt("seqsigwit item")),
        };
        Ok(self.take(len)?.to_vec())
    }
}

fn pushes_script_sig(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    items.iter().for_each(|item| write_push(item, &mut out));
    out
}
