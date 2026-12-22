use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::script::{Script, ScriptBuf};
use bitcoin::{Amount, Block, OutPoint, Sequence, Transaction, TxIn, TxOut, Witness};
use rbitcoin_consensus::error::ConsensusError;
use rbitcoin_consensus::script::interpreter::encode_push;
use rbitcoin_consensus::signet::*;

fn signet_block_1() -> Block {
    deserialize(include_bytes!("../tests/fixtures/signet_block_1.bin")).expect("decode")
}

#[test]
fn signet_challenge_magic_header_and_basic_blocks() {
    let c = default_signet_challenge();
    assert!(c.as_bytes().len() > 70 && c.as_bytes()[0] == 0x51);
    assert_eq!(
        signet_magic(rbitcoin_consensus::testutil::op_true_script().as_script()),
        [0x54, 0xd2, 0x6f, 0xbd]
    );
    assert_eq!(signet_magic(c.as_script()), [0x0a, 0x03, 0xcf, 0x40]);

    let mut push = SIGNET_HEADER.to_vec();
    push.extend_from_slice(&[0x01, 0x02, 0x03]);
    assert_eq!(
        extract_header_payload(&push).unwrap(),
        vec![0x01, 0x02, 0x03]
    );

    let mut spk = vec![0x6a, 0x05];
    spk.extend_from_slice(&SIGNET_HEADER);
    spk.push(0xab);
    let (sol, stripped) = fetch_and_clear_signet_section(&spk).unwrap();
    assert_eq!((sol, stripped[0]), (vec![0xab], 0x6a));

    // Mutated solution fails, to_spend starts with OP_0, genesis prev skips challenge.
    let block = signet_block_1();
    let mut bad_block = block.clone();
    let mut bad_spk = bad_block.txdata[0].output[1]
        .script_pubkey
        .as_bytes()
        .to_vec();
    *bad_spk.last_mut().unwrap() ^= 0xff;
    bad_block.txdata[0].output[1].script_pubkey = ScriptBuf::from_bytes(bad_spk);
    assert!(validate_signet_block_solution(&bad_block, c.as_script()).is_err());

    let (to_spend, _) = signet_challenge_transactions(&block, c.as_script()).unwrap();
    assert_eq!(to_spend.input[0].script_sig.as_bytes()[0], 0x00);

    let mut gen = block.clone();
    gen.header.prev_blockhash = bitcoin::BlockHash::from_byte_array([0u8; 32]);
    gen.txdata.clear();
    validate_signet_block_solution(&gen, Script::from_bytes(&[0x51])).unwrap();

    // Empty block and missing commitment errors.
    let mut empty = block.clone();
    empty.txdata.clear();
    assert!(matches!(
        signet_challenge_transactions(&empty, c.as_script()),
        Err(ConsensusError::BadBlock(_))
    ));
    let mut no_comm = block;
    no_comm.txdata[0].output = vec![rbitcoin_consensus::testutil::op_true_out(1)];
    assert!(matches!(
        signet_challenge_transactions(&no_comm, c.as_script()),
        Err(ConsensusError::BadBlock(_))
    ));
}

/// `signet:` parse errors and bad solutions soften only while collecting.
#[test]
fn review_trust_signet_parse_and_solution_soften_only_while_collecting() {
    let challenge = default_signet_challenge();
    let mut missing = signet_block_1();
    missing.txdata[0].output = vec![rbitcoin_consensus::testutil::op_true_out(1)];
    let hard = validate_signet_block_solution(&missing, challenge.as_script());
    assert!(
        matches!(hard, Err(ConsensusError::BadBlock(s)) if s.contains("signet:")),
        "{hard:?}"
    );
    let guard = rbitcoin_consensus::TrustCollect::enter();
    assert!(validate_signet_block_solution(&missing, challenge.as_script()).is_ok());
    let warns = rbitcoin_consensus::drain_warnings();
    assert!(
        warns
            .iter()
            .any(|(_, e)| matches!(e, ConsensusError::BadBlock(s) if s.starts_with("signet:"))),
        "{warns:?}"
    );
    drop(guard);

    let block = signet_block_1();
    let bad_chal = Script::from_bytes(&[0x00]);
    let hard = validate_signet_block_solution(&block, bad_chal);
    assert!(
        matches!(
            hard,
            Err(ConsensusError::BadBlock("signet solution invalid"))
        ),
        "{hard:?}"
    );
    let guard = rbitcoin_consensus::TrustCollect::enter();
    assert!(validate_signet_block_solution(&block, bad_chal).is_ok());
    let warns = rbitcoin_consensus::drain_warnings();
    assert!(
        warns
            .iter()
            .any(|(_, e)| matches!(e, ConsensusError::BadBlock("signet solution invalid"))),
        "{warns:?}"
    );
    drop(guard);
}

#[test]
fn missing_signet_section_lets_challenge_script_decide() {
    // Bare BIP141 commitment, no SIGNET_HEADER: Core spends with an empty
    // scriptSig and witness and lets VerifyScript decide for any challenge.
    let cb = coinbase_outputs(vec![bip141_commitment_spk(0x00)]);
    let block = Block {
        header: bitcoin::block::Header {
            version: bitcoin::block::Version::ONE,
            prev_blockhash: bitcoin::BlockHash::from_byte_array([1u8; 32]),
            merkle_root: bitcoin::TxMerkleNode::from_byte_array([0u8; 32]),
            time: 1,
            bits: bitcoin::CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        },
        txdata: vec![cb],
    };
    for challenge in [vec![0x51], vec![0x52], vec![0x74, 0x00, 0x87]] {
        let challenge = ScriptBuf::from_bytes(challenge);
        let (to_spend, to_sign) =
            signet_challenge_transactions(&block, challenge.as_script()).unwrap();
        assert!(to_sign.input[0].script_sig.is_empty());
        assert!(to_sign.input[0].witness.is_empty());
        assert_eq!(to_spend.output[0].script_pubkey, challenge);
        validate_signet_block_solution(&block, challenge.as_script()).unwrap();
    }
    let err =
        validate_signet_block_solution(&block, default_signet_challenge().as_script()).unwrap_err();
    assert!(err.to_string().contains("signet solution invalid"), "{err}");
}

#[test]
fn push_data_and_section_fetch_clear_encodings() {
    let mut short = Vec::new();
    encode_push(&mut short, &[0xab]);
    assert_eq!(short, vec![0x01, 0xab]);
    let mid = vec![0u8; 0x4c];
    let mut out = Vec::new();
    encode_push(&mut out, &mid);
    assert_eq!((out[0], out[1], &out[2..]), (0x4c, 0x4c, mid.as_slice()));
    let long = vec![0x11u8; 300];
    let mut out2 = Vec::new();
    encode_push(&mut out2, &long);
    assert_eq!(
        (out2[0], u16::from_le_bytes([out2[1], out2[2]]), &out2[3..]),
        (0x4d, 300, long.as_slice())
    );

    let mut payload = SIGNET_HEADER.to_vec();
    payload.extend_from_slice(&[0xde, 0xad]);
    let mut spk = vec![0x6a, 0x4c, payload.len() as u8];
    spk.extend_from_slice(&payload);
    let (sol, stripped) = fetch_and_clear_signet_section(&spk).unwrap();
    assert_eq!((sol, stripped[0]), (vec![0xde, 0xad], 0x6a));

    let mut payload2 = SIGNET_HEADER.to_vec();
    payload2.push(0xbe);
    let mut spk2 = vec![0x6a, 0x4d];
    spk2.extend_from_slice(&(payload2.len() as u16).to_le_bytes());
    spk2.extend_from_slice(&payload2);
    assert_eq!(fetch_and_clear_signet_section(&spk2).unwrap().0, vec![0xbe]);
    spk2.push(0x51);
    let (sol2, repl2) = fetch_and_clear_signet_section(&spk2).unwrap();
    assert!(sol2 == vec![0xbe] && repl2.ends_with(&[0x51]));

    for none_case in [
        &[0x05, 0x01][..],
        &[0x4c, 0x05, 0x01][..],
        &[0x4d, 0x05, 0x00, 0x01][..],
        &[0x4e, 0x05, 0x00, 0x00, 0x00, 0x01][..],
        &[0x00, 0x51][..],
        &[0x03, 0xaa, 0xbb, 0xcc][..],
        &[0x6a, 0x51][..],
    ] {
        assert!(
            fetch_and_clear_signet_section(none_case).is_none(),
            "{none_case:?}"
        );
    }
}

#[test]
#[allow(clippy::cognitive_complexity)] // one parser, many length boundaries
fn compact_size_and_solution_parse_errors() {
    use rbitcoin_primitives::read_compact_size_from;
    assert_eq!(read_compact_size_from(&mut (&[0u8][..])).unwrap(), 0);
    assert_eq!(read_compact_size_from(&mut (&[252u8][..])).unwrap(), 252);
    // 253 + u16 LE
    let mut r = &[253u8, 0x01, 0x00][..];
    assert_eq!(read_compact_size_from(&mut r).unwrap(), 1);
    // 254 + u32
    let mut r = &[254u8, 0x02, 0x00, 0x00, 0x00][..];
    assert_eq!(read_compact_size_from(&mut r).unwrap(), 2);
    // 255 + u64
    let mut r = &[255u8, 0x03, 0, 0, 0, 0, 0, 0, 0][..];
    assert_eq!(read_compact_size_from(&mut r).unwrap(), 3);

    assert!(read_compact_size_from(&mut (&[][..])).is_err());
    assert!(read_compact_size_from(&mut (&[253u8][..])).is_err());
    assert!(read_compact_size_from(&mut (&[254u8, 0][..])).is_err());
    assert!(read_compact_size_from(&mut (&[255u8, 0, 0, 0][..])).is_err());

    // A push that is only the header has no payload (`len > header`, not `>=`).
    let mut header_only = vec![SIGNET_HEADER.len() as u8];
    header_only.extend_from_slice(&SIGNET_HEADER);
    assert!(fetch_and_clear_signet_section(&header_only).is_none());
    // Script bytes that end the buffer are not "short"; the witness count is.
    let err = parse_signet_solution(&[0x01, 0xaa]).unwrap_err();
    assert!(!err.to_string().contains("scriptSig short"), "{err}");
    // A witness item that fills the buffer is complete.
    let (ss, wit) = parse_signet_solution(&[0x00, 0x01, 0x01, 0xaa]).unwrap();
    assert!(ss.is_empty());
    assert_eq!(wit.to_vec(), vec![vec![0xaa]]);
    // Empty solution: scriptSig compact 0 + witness count 0.
    let (ss, wit) = parse_signet_solution(&[0x00, 0x00]).unwrap();
    assert!(ss.is_empty());
    assert_eq!(wit.len(), 0);
    // Truncated CompactSize in the solution.
    assert!(parse_signet_solution(&[253]).is_err());
    // Extraneous tail.
    assert!(parse_signet_solution(&[0x00, 0x00, 0xff]).is_err());
    // Short script.
    assert!(parse_signet_solution(&[0x02, 0xaa]).is_err());
    // Short witness item.
    assert!(parse_signet_solution(&[0x00, 0x01, 0x02, 0xaa]).is_err());
    // Non-minimal witness count 0 (253, 0x0000).
    let err = parse_signet_solution(&[0x00, 253, 0x00, 0x00]).unwrap_err();
    assert!(err.to_string().contains("non-minimal"), "{err}");
    // 253 is the smallest minimal 3-byte encoding. `v <= 253` rejects it.
    let mut at_253 = vec![253, 253, 0];
    at_253.extend(vec![0x11u8; 253]);
    at_253.push(0);
    let (ss, wit) = parse_signet_solution(&at_253).unwrap();
    assert_eq!(ss.len(), 253);
    assert_eq!(wit.len(), 0);
    // u16::MAX fits in 3 bytes, so a 5-byte form is non-minimal.
    let err = parse_signet_solution(&[254, 0xff, 0xff, 0x00, 0x00]).unwrap_err();
    assert!(err.to_string().contains("non-minimal"), "{err}");
    let err = parse_signet_solution(&[254, 0x00, 0x00, 0x00]).unwrap_err();
    assert!(err.to_string().contains("compact size"), "{err}");
    let err = parse_signet_solution(&[255, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]).unwrap_err();
    assert!(err.to_string().contains("non-minimal"), "{err}");
    let err = parse_signet_solution(&[255, 0, 0, 0, 0, 0, 0, 0]).unwrap_err();
    assert!(err.to_string().contains("compact size"), "{err}");
    // Huge count must fail before allocating the stack.
    let mut huge = vec![0x00, 255];
    huge.extend_from_slice(&u64::MAX.to_le_bytes());
    assert!(parse_signet_solution(&huge).is_err());
}

#[test]
fn signet_section_pushdata4_and_minimal_reencode() {
    let mut script = vec![0x4e, 8, 0, 0, 0];
    script.extend_from_slice(&SIGNET_HEADER);
    script.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
    let (sol, repl) = fetch_and_clear_signet_section(&script).expect("pushdata4");
    assert_eq!(sol, vec![0xaa, 0xbb, 0xcc, 0xdd]);
    assert_eq!(&repl[..5], &[4, 0xec, 0xc7, 0xda, 0xa2]);
    // Four single-byte opcodes put pc at 5, so `pc * k` is not `pc + k`.
    let mut shifted = vec![0x51, 0x51, 0x51, 0x51, 0x4e, 5, 0, 0, 0];
    shifted.extend_from_slice(&SIGNET_HEADER);
    shifted.push(0x7e);
    // After the payload. `pc *= n` skips this opcode.
    shifted.push(0x52);
    let (sol, repl) = fetch_and_clear_signet_section(&shifted).expect("shifted pushdata4");
    assert_eq!(sol, vec![0x7e]);
    assert_eq!(repl.iter().filter(|b| **b == 0x51).count(), 4);
    assert!(repl.ends_with(&[0x52]), "{repl:?}");
    // Exactly three length bytes: `pc + 3 == len` must not read past the script.
    assert!(fetch_and_clear_signet_section(&[0x51, 0x51, 0x51, 0x51, 0x4e, 0, 0, 0]).is_none());
    // Non-minimal OP_PUSHDATA1 of one byte re-encodes as a direct push.
    let (sol, repl) = fetch_and_clear_signet_section(&[
        0x4c, 8, 0xec, 0xc7, 0xda, 0xa2, 1, 2, 3, 4, 0x4c, 1, 0xab,
    ])
    .expect("pushdata1");
    assert_eq!(sol, vec![1, 2, 3, 4]);
    assert!(repl.ends_with(&[1, 0xab]), "{repl:?}");
    // Truncation after a parsed section keeps the solution.
    let mut partial = vec![0x05];
    partial.extend_from_slice(&SIGNET_HEADER);
    partial.push(0x11);
    partial.push(0x4c);
    let (sol, _) = fetch_and_clear_signet_section(&partial).expect("truncated tail");
    assert_eq!(sol, vec![0x11]);
}

#[test]
fn signet_section_reencodes_pushes_like_core_cscript() {
    // Core FetchAndClearCommitmentSection: an empty push (OP_0 or a zero-length
    // PUSHDATA1/2/4) is re-emitted as its bare opcode; a non-empty push goes
    // through CScript `<<` (direct, PUSHDATA1, PUSHDATA2, or PUSHDATA4).
    let mut spk = vec![0x6a, 0x4c, 0x00, 0x05];
    spk.extend_from_slice(&SIGNET_HEADER);
    spk.extend_from_slice(&[0x11, 0x4d, 0x00, 0x00, 0x4e, 0x00, 0x00, 0x00, 0x00, 0x00]);
    let (sol, repl) = fetch_and_clear_signet_section(&spk).expect("section");
    assert_eq!(sol, vec![0x11]);
    let mut want = vec![0x6a, 0x4c, 0x04];
    want.extend_from_slice(&SIGNET_HEADER);
    want.extend_from_slice(&[0x4d, 0x4e, 0x00]);
    assert_eq!(repl, want);

    let big = vec![0x22u8; 0x1_0000];
    let mut spk = vec![0x05];
    spk.extend_from_slice(&SIGNET_HEADER);
    spk.push(0x11);
    spk.extend_from_slice(&[0x4e, 0x00, 0x00, 0x01, 0x00]);
    spk.extend_from_slice(&big);
    let (_, repl) = fetch_and_clear_signet_section(&spk).expect("section");
    let mut want = vec![0x04];
    want.extend_from_slice(&SIGNET_HEADER);
    want.extend_from_slice(&[0x4e, 0x00, 0x00, 0x01, 0x00]);
    want.extend_from_slice(&big);
    assert_eq!(repl, want);
}

#[test]
fn modified_merkle_and_witness_commitment_index() {
    let block = signet_block_1();
    assert!(witness_commitment_index(&block.txdata[0]).is_some());
    let cb = block.txdata[0].clone();
    assert_eq!(
        Some(modified_merkle_root(&cb, &txids_of(&block)).unwrap()),
        block.compute_merkle_root()
    );
    let solo = Block {
        header: block.header,
        txdata: vec![cb.clone()],
    };
    assert_eq!(
        modified_merkle_root(&cb, &txids_of(&solo))
            .unwrap()
            .to_byte_array(),
        cb.compute_txid().to_byte_array()
    );

    let dummy = |n: u8| {
        rbitcoin_consensus::testutil::tx_v1(
            vec![rbitcoin_consensus::testutil::tx_in_max(
                bitcoin::Txid::from_byte_array([n; 32]),
                0,
            )],
            vec![rbitcoin_consensus::testutil::op_true_out(1)],
        )
    };
    let multi = Block {
        header: block.header,
        txdata: vec![cb.clone(), dummy(1), dummy(2)],
    };
    assert_eq!(
        Some(modified_merkle_root(&cb, &txids_of(&multi)).unwrap()),
        multi.compute_merkle_root()
    );

    let tx = coinbase_outputs(vec![
        bip141_commitment_spk(0x00),
        bip141_commitment_spk(0x11),
    ]);
    assert_eq!(witness_commitment_index(&tx), Some(1));
    let sub = vec![0x6a, 0x04, 0xaa, 0x21, 0xa9, 0xed];
    assert_eq!(
        witness_commitment_index(&coinbase_outputs(vec![
            sub.clone(),
            bip141_commitment_spk(0x22)
        ])),
        Some(1)
    );
    assert!(witness_commitment_index(&coinbase_outputs(vec![sub])).is_none());
}

fn bip141_commitment_spk(hash_byte: u8) -> Vec<u8> {
    let mut v = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
    v.extend(std::iter::repeat_n(hash_byte, 32));
    v
}

fn coinbase_outputs(spks: Vec<Vec<u8>>) -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::ONE,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(vec![0x00, 0x00]),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: spks
            .into_iter()
            .map(|script_pubkey| TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::from_bytes(script_pubkey),
            })
            .collect(),
    }
}

fn challenge_pair(spk: ScriptBuf) -> (Transaction, Transaction) {
    let to_spend = Transaction {
        version: bitcoin::transaction::Version::non_standard(0),
        lock_time: LockTime::ZERO,
        input: vec![rbitcoin_consensus::testutil::tx_in_out(
            OutPoint::null(),
            Sequence::ZERO,
        )],
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: spk,
        }],
    };
    let txid = to_spend.compute_txid();
    let to_sign = Transaction {
        version: bitcoin::transaction::Version::non_standard(0),
        lock_time: LockTime::ZERO,
        input: vec![rbitcoin_consensus::testutil::tx_in(txid, 0, Sequence::ZERO)],
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(vec![0x6a]),
        }],
    };
    (to_spend, to_sign)
}

fn txids_of(block: &Block) -> Vec<[u8; 32]> {
    block
        .txdata
        .iter()
        .map(|tx| tx.compute_txid().to_byte_array())
        .collect()
}

#[test]
fn signet_challenge_spend_and_txid_slice_contracts() {
    let op_true2 = ScriptBuf::from_bytes(vec![0x51, 0x51]);
    let (to_spend, to_sign) = challenge_pair(op_true2.clone());
    verify_challenge_spend(&to_spend, &to_sign, op_true2.as_script()).unwrap();

    let mut spk = vec![0x00, 0x14];
    spk.extend([0u8; 20]);
    let p2wpkh = ScriptBuf::from_bytes(spk);
    let (to_spend, to_sign) = challenge_pair(p2wpkh.clone());
    assert!(verify_challenge_spend(&to_spend, &to_sign, p2wpkh.as_script()).is_err());

    let block: Block =
        deserialize(include_bytes!("../tests/fixtures/signet_block_200001.bin")).unwrap();
    assert!(block.txdata.len() > 1);
    let challenge = default_signet_challenge();
    let mut txids = txids_of(&block);
    validate_signet_block_solution_with_txids(&block, challenge.as_script(), &txids).unwrap();
    txids[0] = [0xab; 32];
    validate_signet_block_solution_with_txids(&block, challenge.as_script(), &txids).unwrap();
    txids[1][0] ^= 1;
    assert!(matches!(
        validate_signet_block_solution_with_txids(&block, challenge.as_script(), &txids),
        Err(ConsensusError::BadBlock("signet solution invalid"))
    ));

    let txids = txids_of(&block);
    let guard = rbitcoin_consensus::TrustCollect::enter();
    for wrong in [&txids[..0], &txids[..txids.len() - 1]] {
        assert!(matches!(
            validate_signet_block_solution_with_txids(&block, challenge.as_script(), wrong),
            Err(ConsensusError::Internal("invariant: signet txid count"))
        ));
    }
    assert!(rbitcoin_consensus::drain_warnings().is_empty());
    drop(guard);
}
