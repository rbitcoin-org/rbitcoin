fn f() {
    let _ = [#[cfg(unix)] || true];
    let _ = [
        #[cfg(
            unix
        )]
        || true
    ];
    #
    [allow(unused)]
    || true;
}

#!
[allow(unused)]
fn g() {
    || true;
}
