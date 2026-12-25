pub fn takes(
    #[cfg(test)] hook: u32,
    value: Option<u32>,
) -> u32 {
    value.unwrap()
}

pub fn next(v: Option<u32>) -> u32 {
    v.unwrap()
}
