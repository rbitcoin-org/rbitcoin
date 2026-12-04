fn f(a: bool, b: bool) -> bool {
    'out: loop {
        break 'out if a { true } else { false } && b;
    }
}
