pub fn f(ready: bool) -> bool {
    'out: loop {
        break 'out { true } && ready;
    }
}
