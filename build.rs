//! Build script: tells `src/lib.rs` whether this is a release-profile build, so the test-only
//! `fixture-root` feature is refused there even with debug assertions forced on (review
//! R2-3). Cargo sets `PROFILE` to `release` for `release` and every profile inheriting it.

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rustc-check-cfg=cfg(ouro_config_release_profile)");
    if std::env::var("PROFILE").is_ok_and(|profile| profile == "release") {
        println!("cargo::rustc-cfg=ouro_config_release_profile");
    }
}
