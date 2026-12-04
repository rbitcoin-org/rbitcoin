fn prod(a: bool, b: bool) -> bool {
    a || b
}

#[cfg(test)]
fn hidden(a: bool, b: bool) -> bool {
    a && b && a
}
