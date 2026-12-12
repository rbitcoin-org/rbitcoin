use bitcoin_hashes::{sha256 as reference, Hash};
use rbitcoin_primitives::sha256::{sha256, sha256d, Sha256Engine};

/// Txids and on-disk keys must not change with the backend this CPU selects:
/// every length across three compression blocks, fed in two pieces around the
/// block and padding boundaries, equals `bitcoin_hashes`.
#[test]
fn sha256_matches_bitcoin_hashes_at_every_length_and_split() {
    let data: Vec<u8> = (0..200u32).map(|i| (i * 31 + 7) as u8).collect();
    for len in 0..=data.len() {
        let msg = &data[..len];
        let want = reference::Hash::hash(msg).to_byte_array();
        let want_double = reference::Hash::hash(&want).to_byte_array();
        assert_eq!(sha256(msg), want, "len {len}");
        assert_eq!(sha256d(msg), want_double, "len {len}");
        for split in [0, 1, 55, 56, 63, 64, 65, 128] {
            if split > len {
                continue;
            }
            let mut eng = Sha256Engine::new();
            eng.input(&msg[..split]);
            std::io::Write::write_all(&mut eng, &msg[split..]).unwrap();
            assert_eq!(eng.finish_double(), want_double, "len {len} split {split}");
        }
    }
}
