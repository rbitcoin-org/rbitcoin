const FOO: bool = true && true;

fn f(ready: bool) -> bool {
    let x = const { true } && ready;
    let _ = FOO;
    x
}
