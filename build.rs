//! With the `xdp` feature, compiles the XDP program (bpf/flowspec.bpf.c)
//! into an eBPF object that is embedded in the binary. The source needs
//! nothing but clang; set CLANG to use a specific one. Without the feature
//! nothing is compiled and clang is not needed.

use std::env;
use std::path::PathBuf;
use std::process::Command;

const SOURCE: &str = "bpf/flowspec.bpf.c";

fn main() {
    if env::var_os("CARGO_FEATURE_XDP").is_none() {
        return;
    }

    println!("cargo:rerun-if-changed={}", SOURCE);
    println!("cargo:rerun-if-env-changed=CLANG");

    let clang = env::var("CLANG").unwrap_or_else(|_| "clang".to_string());
    let out =
        PathBuf::from(env::var("OUT_DIR").expect("cargo sets OUT_DIR")).join("flowspec.bpf.o");

    // -g emits the BTF that describes the maps; -O2 is required for the
    // verifier to accept the code
    let status = Command::new(&clang)
        .args([
            "-O2", "-g", "-Wall", "-Werror", "-target", "bpf", "-c", SOURCE, "-o",
        ])
        .arg(&out)
        .status();

    match status {
        Ok(status) if status.success() => {}
        Ok(status) => panic!("{} failed to compile {}: {}", clang, SOURCE, status),
        Err(e) => panic!(
            "cannot run {} to compile {} ({}); install clang or set CLANG",
            clang, SOURCE, e
        ),
    }
}
