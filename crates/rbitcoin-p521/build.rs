//! Compiles the vendored libsecp521r1 the way the reference branch of
//! Bitcoin Core does (`src/crypto/p521/CMakeLists.txt`): C90 with GNU
//! extensions, `ECMULT_WINDOW_SIZE=13`, the extrakeys and schnorrsig modules,
//! no API visibility attributes,
//! and portable C units: the library and its two precomputed tables.

fn main() {
    let lib = std::path::Path::new("libsecp521r1");
    let mut build = cc::Build::new();
    build
        .files([
            "c/secp521r1.c",
            "c/precomputed_ecmult.c",
            "c/precomputed_ecmult_gen.c",
        ])
        .include(lib.join("p521/src"))
        .include(lib.join("src"))
        .include(lib.join("p521/include"))
        .define("ECMULT_WINDOW_SIZE", "13")
        .define("ENABLE_MODULE_EXTRAKEYS", None)
        .define("ENABLE_MODULE_SCHNORRSIG", None)
        .define("SECP521R1_STATIC", None)
        // As Core: no API visibility attributes on the library's symbols.
        .define("SECP521R1_NO_API_VISIBILITY_ATTRIBUTES", None)
        .warnings(false);
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        build.std("gnu90");
        // As Core's C_VISIBILITY_PRESET: the library's symbols stay hidden.
        build.flag("-fvisibility=hidden");
    }
    build.compile("secp521r1");
    println!("cargo:rerun-if-changed=c");
    println!("cargo:rerun-if-changed=libsecp521r1");
}
