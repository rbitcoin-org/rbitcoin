//! Compiles the vendored libbkcurves the way the reference branch of
//! Bitcoin Core does (`src/crypto/bk/CMakeLists.txt`): C90 with GNU
//! extensions, `ECMULT_WINDOW_SIZE=15`, the extrakeys and schnorrsig modules,
//! and portable C units: each curve's library and its two precomputed tables.

fn main() {
    let lib = std::path::Path::new("libbkcurves");
    let mut build = cc::Build::new();
    build
        .files([
            "c/bk383.c",
            "c/bk511.c",
            "c/precomputed_ecmult_bk383.c",
            "c/precomputed_ecmult_bk511.c",
            "c/precomputed_ecmult_gen_bk383.c",
            "c/precomputed_ecmult_gen_bk511.c",
        ])
        .include(lib.join("bk/src"))
        .include(lib.join("src"))
        .include(lib.join("bk/include"))
        .define("ECMULT_WINDOW_SIZE", "15")
        .define("ENABLE_MODULE_EXTRAKEYS", None)
        .define("ENABLE_MODULE_SCHNORRSIG", None)
        .define("BK383_STATIC", None)
        .define("BK511_STATIC", None)
        .warnings(false);
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        build.std("gnu90");
    }
    build.compile("bkcurves");
    println!("cargo:rerun-if-changed=c");
    println!("cargo:rerun-if-changed=libbkcurves");
}
