use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=src/nat6.bpf.c");
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/nat6.bpf.c");
    let obj = out.join("nat6.bpf.o");
    let compiler = ["clang-19", "clang"].into_iter().find(|name| {
        Command::new(name)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    });
    let Some(compiler) = compiler else {
        panic!("clang is required to build the embedded NAT66 BPF object");
    };
    let machine = Command::new("gcc")
        .arg("-dumpmachine")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "aarch64-linux-gnu".to_string());
    let include = format!("/usr/include/{machine}");
    let status = Command::new(compiler)
        .args(["-target", "bpf", "-O2", "-g", "-Wall", "-Werror", "-I"])
        .arg(&include)
        .arg("-c")
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .status()
        .expect("start clang for NAT66 BPF object");
    if !status.success() {
        panic!("failed to compile {} with {compiler}", src.display());
    }
    println!("cargo:rerun-if-changed={}", src.display());
}
