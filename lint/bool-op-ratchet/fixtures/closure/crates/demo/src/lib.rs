fn f(a: bool) -> bool {
    let g = || a;
    let h = || a && a;
    let _ = Some(1).map(|| 1);
    h() && g()
}
