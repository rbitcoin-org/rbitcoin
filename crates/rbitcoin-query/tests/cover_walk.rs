use rbitcoin_primitives::Fk;
use rbitcoin_query::write_create_loc::WriteCreateLocRam;
use rbitcoin_store::CreateLocPair;

fn pair(n: u64) -> CreateLocPair {
    CreateLocPair {
        txout: (n * 10, 8),
        spent: (n * 9, 8),
        n_out: 1,
    }
}

/// One id past a pack is outside it. An overlapping later pack does not
/// hide the lower height that still covers the id.
#[test]
fn cover_height_excludes_the_next_id_and_keeps_the_earlier_pack() {
    let mut m = WriteCreateLocRam::default();
    m.note(
        1,
        9,
        &[Fk(10), Fk(11), Fk(12)],
        &[pair(10), pair(11), pair(12)],
    );
    assert_eq!(m.cover_height(Fk(13)), None);
    m.note(5, 9, &[Fk(11)], &[pair(11)]);
    assert_eq!(m.cover_height(Fk(11)), Some(1));
}
