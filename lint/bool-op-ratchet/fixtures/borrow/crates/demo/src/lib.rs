fn f(x: &&u8) -> bool {
    let _y: &&u8 = &&*x;
    let a = true;
    a && *_y == 1
}
