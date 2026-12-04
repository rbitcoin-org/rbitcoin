fn f(b: bool) -> bool {
    let x = match () { () => true } && b;
    x
}
