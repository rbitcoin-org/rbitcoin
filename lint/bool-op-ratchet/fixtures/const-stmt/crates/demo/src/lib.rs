fn f() -> impl Fn() -> bool {
    const {} || true
}
