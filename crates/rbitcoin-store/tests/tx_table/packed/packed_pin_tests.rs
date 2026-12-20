//! Neighborhood pins for packed tx cursors the broader suite does not reach.
use rbitcoin_primitives::{write_compact_size, write_uleb128, Fk};
use rbitcoin_store::compact::{
    input_flags, SCRIPT_KIND_V17_OP_TRUE, SCRIPT_KIND_V17_P2PKH, SCRIPT_KIND_V17_P2TR,
};
use rbitcoin_store::tx_table::packed::*;
use rbitcoin_store::tx_table::{OutputRecord, TxRecord};
use rbitcoin_store::StoreError;

fn secret() -> rbitcoin_store::store_secret::StoreSecret {
    rbitcoin_store::store_secret::StoreSecret::from_bytes([0x5a; 32])
}

fn packed_outs(values: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let tx = TxRecord {
        txid: [1u8; 32],
        version: 1,
        locktime: 0,
        input_count: 0,
        output_count: values.len() as u32,
    };
    let outputs: Vec<_> = values
        .iter()
        .map(|(v, s)| OutputRecord::unspent(*v, s.clone()))
        .collect();
    let mut raw = Vec::new();
    encode_packed_tx_with_secret(&tx, &[], &outputs, &mut raw, None);
    raw
}

/// A full hash is XORed. A short payload is left as plaintext.
#[test]
fn xor_kind_flips_a_full_hash_and_keeps_a_short_payload() {
    let sec = secret();
    let mut p2pkh = [0x11u8; 20];
    xor_script_kind_v17_payload(SCRIPT_KIND_V17_P2PKH, &mut p2pkh, &sec);
    assert_ne!(p2pkh, [0x11u8; 20]);
    xor_script_kind_v17_payload(SCRIPT_KIND_V17_P2PKH, &mut p2pkh, &sec);
    assert_eq!(p2pkh, [0x11u8; 20]);

    let mut short20 = [0x11u8; 19];
    xor_script_kind_v17_payload(SCRIPT_KIND_V17_P2PKH, &mut short20, &sec);
    assert_eq!(short20, [0x11u8; 19]);

    let mut p2tr = [0x22u8; 32];
    xor_script_kind_v17_payload(SCRIPT_KIND_V17_P2TR, &mut p2tr, &sec);
    assert_ne!(p2tr, [0x22u8; 32]);
    xor_script_kind_v17_payload(SCRIPT_KIND_V17_P2TR, &mut p2tr, &sec);
    assert_eq!(p2tr, [0x22u8; 32]);

    let mut short32 = [0x22u8; 31];
    xor_script_kind_v17_payload(SCRIPT_KIND_V17_P2TR, &mut short32, &sec);
    assert_eq!(short32, [0x22u8; 31]);
}

/// Four sequence bytes are part of the prevout span when the sequence is not final.
#[test]
fn skip_sequence_counts_four_bytes_when_the_sequence_is_not_final() {
    let flags = input_flags::EMPTY_SCRIPT | input_flags::EMPTY_WITNESS;
    let mut buf = vec![flags];
    buf.extend_from_slice(&9u64.to_le_bytes());
    buf.push(4);
    buf.extend_from_slice(&0x11u32.to_le_bytes());
    let (fk, vout, used) = InputRecord::decode_prevout_at(&buf).unwrap();
    assert_eq!((fk, vout, used), (Fk(9), 4, buf.len()));
}

/// Eight fk bytes with no vout byte are not a truncated fk.
#[test]
fn read_inline_prevout_rejects_a_missing_vout_after_a_full_fk() {
    let exact = 7u64.to_le_bytes();
    match read_inline_prevout(&exact, 0, &mut 0) {
        Err(StoreError::Corrupt(m)) => {
            assert!(m.contains("compact size empty"), "{m}");
        }
        other => panic!("{other:?}"),
    }
}

/// `u32::MAX` is a legal prevout index.
#[test]
fn read_inline_prevout_accepts_vout_at_u32_max() {
    let mut buf = 3u64.to_le_bytes().to_vec();
    write_compact_size(&mut buf, u64::from(u32::MAX));
    let got = read_inline_prevout(&buf, 0, &mut 0).unwrap();
    assert_eq!(got, Some((Fk(3), u32::MAX)));
}

/// The u40 fk and the u16 vin are both legal at the top of the field.
#[test]
fn pack_spent_field_accepts_the_top_of_each_cap() {
    let packed = pack_spent_field(Fk(SPENT_FK_U40_MAX), SPENT_VIN_U16_MAX).unwrap();
    assert_eq!(
        unpack_spent_field(packed).unwrap(),
        (Fk(SPENT_FK_U40_MAX), SPENT_VIN_U16_MAX)
    );
}

/// A slot may be followed by the next record. The decoder reads eight bytes.
#[test]
fn decode_spent_slot_reads_eight_bytes_from_a_longer_slice() {
    let mut raw = encode_spent_slot(0, Fk(7), 3).unwrap().to_vec();
    raw.push(0xff);
    let got = decode_spent_slot(&raw).unwrap();
    assert_eq!(got, (0, Fk(7), 3));
}

/// The second output is covered only when the first output's length is added.
/// The final boolean is what says the last output was the last needed vout.
#[test]
fn txout_first_page_covers_a_later_vout_and_the_last_one() {
    // Version 4 writes a 4-byte version after the flag, so the cursor is not 1.
    // Doubling the first output's length then differs from adding it.
    let tx = TxRecord {
        txid: [1u8; 32],
        version: 4,
        locktime: 0,
        input_count: 0,
        output_count: 2,
    };
    let outputs = vec![
        OutputRecord::unspent(10, vec![0x51]),
        OutputRecord::unspent(11, vec![0x52]),
    ];
    let mut two = Vec::new();
    encode_packed_tx_with_secret(&tx, &[], &outputs, &mut two, None);
    assert!(txout_first_page_covers_need(&two, 2, &[1]));
    let one = packed_outs(&[(10, vec![0x51])]);
    assert!(txout_first_page_covers_need(&one, 1, &[0]));
}

/// Two inline prevouts. The second edge starts after the first record.
#[test]
fn scan_seqsigwit_prevouts_reads_the_second_edge() {
    let mut raw = Vec::new();
    for (fk, vout) in [(Fk(4), 1u8), (Fk(8), 2u8)] {
        raw.push(input_flags::EMPTY_SCRIPT | input_flags::EMPTY_WITNESS | input_flags::SEQ_FINAL);
        raw.extend_from_slice(&fk.0.to_le_bytes());
        raw.push(vout);
    }
    let got = scan_seqsigwit_prevouts(&raw, 2).unwrap();
    assert_eq!(got, vec![(Fk(4), 1), (Fk(8), 2)]);
}

/// Mantissa 128 is two ULEB bytes. The x-only key starts after both.
#[test]
fn scan_packed_p2tr_outs_reads_a_two_byte_mantissa() {
    // Version 4 makes the amount cursor 6, so doubling it is not the two-byte add.
    let mut raw = Vec::new();
    TxRecord {
        txid: [0u8; 32],
        version: 4,
        locktime: 0,
        input_count: 0,
        output_count: 1,
    }
    .encode_body_meta_into(&mut raw);
    raw.push(SCRIPT_KIND_V17_P2TR);
    write_uleb128(&mut raw, 128);
    let xonly = [0xabu8; 32];
    raw.extend_from_slice(&xonly);
    let rows = scan_packed_p2tr_outs(&raw, 1, None).unwrap();
    assert_eq!(rows, vec![(0, xonly, 128)]);
}

/// One flag byte is not "packed outputs short". The amount byte is what is missing.
#[test]
fn visit_packed_scripts_names_a_missing_amount_not_a_short_header() {
    let mut raw = Vec::new();
    TxRecord {
        txid: [0u8; 32],
        version: 2,
        locktime: 0,
        input_count: 0,
        output_count: 1,
    }
    .encode_body_meta_into(&mut raw);
    raw.push(SCRIPT_KIND_V17_OP_TRUE);
    let err = visit_packed_scripts(&raw, 1, None, |_| Ok(())).unwrap_err();
    assert!(!format!("{err}").contains("packed outputs short"), "{err}");
}

/// A vout past the output count is corrupt even though the body itself is intact.
#[test]
fn decode_packed_outs_rejects_a_vout_past_the_end() {
    let raw = packed_outs(&[(10, vec![0x51])]);
    let err = decode_packed_tx_outs_exact(&raw, 1, &[1], None).unwrap_err();
    assert!(format!("{err}").contains("need_vouts missing"), "{err}");
}
