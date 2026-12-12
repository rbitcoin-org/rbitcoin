//! Compiles the vendored libbkcurves the way the reference branch of
//! Bitcoin Core does (`src/crypto/bk/CMakeLists.txt`): C90 with GNU
//! extensions, `ECMULT_WINDOW_SIZE=15`, one portable C unit per curve.

fn main() {
    let lib = std::path::Path::new("libbkcurves");
    let mut build = cc::Build::new();
    build
        .files(["c/bk383.c", "c/bk511.c"])
        .include(lib.join("bk/src"))
        .include(lib.join("src"))
        .include(lib.join("bk/include"))
        .define("ECMULT_WINDOW_SIZE", "15")
        .warnings(false);
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        build.std("gnu90");
    }
    build.compile("bkcurves");
    println!("cargo:rerun-if-changed=c");
    println!("cargo:rerun-if-changed=libbkcurves");
}
