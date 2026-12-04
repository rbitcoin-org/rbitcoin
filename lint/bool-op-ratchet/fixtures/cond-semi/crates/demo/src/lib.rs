fn f(a: bool, b: bool) -> bool {
    let value = if { let x = a; x } { true } else { false } && b;
    value
}
