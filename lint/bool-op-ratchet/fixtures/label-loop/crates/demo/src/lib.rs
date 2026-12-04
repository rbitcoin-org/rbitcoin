fn f(enabled: bool) -> bool {
    let ok = 'out: loop {
        break 'out true;
    } && enabled;
    ok
}
