/// SubmitSolution is 20 fixed bytes plus a 2-byte length and a u16 body.
#[test]
fn max_client_payload_fits_one_submit_solution() {
    assert_eq!(rbitcoin_sv2::transport::MAX_CLIENT_PAYLOAD, 65_557);
}
