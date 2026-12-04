fn f(a: bool) -> impl Fn() -> bool {
    if a {} else {} || true
}
