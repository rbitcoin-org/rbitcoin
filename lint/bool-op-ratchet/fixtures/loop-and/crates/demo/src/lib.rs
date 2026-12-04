fn f(a: bool, enabled: bool) -> bool {
    let ok = loop { break a; } && enabled;
    ok
}
