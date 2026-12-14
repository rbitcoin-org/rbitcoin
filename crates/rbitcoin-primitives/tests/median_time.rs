use rbitcoin_primitives::median_time::*;

#[test]
fn at_least_eleven_is_eleven_timestamps() {
    let ten = [1u32; 10];
    assert!(MedianWindow::at_least_eleven(&ten).is_none());
    let eleven = [1u32; 11];
    let window = MedianWindow::at_least_eleven(&eleven).expect("eleven");
    assert_eq!(median_time_past_times(window), 1);
}

#[test]
fn empty_median_time_is_an_error() {
    match MedianWindow::new(&[]) {
        Err(err) => assert!(err.contains("median"), "{err}"),
        Ok(_) => panic!("empty median window"),
    }
}
