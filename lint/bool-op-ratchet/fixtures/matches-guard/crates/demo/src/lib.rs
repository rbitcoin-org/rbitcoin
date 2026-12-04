fn f(value: Option<bool>, enabled: bool, ready: bool) -> bool {
    let ok = matches!(value, Some(v) if v) && { enabled } && ready;
    ok
}
