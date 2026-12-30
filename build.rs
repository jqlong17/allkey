use std::{env, path::PathBuf, process::Command};

fn xcrun(args: &[&str]) -> PathBuf {
    let output = Command::new("/usr/bin/xcrun").args(args).output().expect("xcrun");
    assert!(
        output.status.success(),
        "Install the Xcode command line tools"
    );
    PathBuf::from(String::from_utf8(output.stdout).unwrap().trim())
}

fn main() {
    println!("cargo:rerun-if-changed=src/device/macos.swift");
    println!("cargo:rerun-if-changed=packaging/windows/allkey.manifest");
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        // Nested clap builders can exhaust the default 1 MiB main stack in debug builds.
        println!("cargo:rustc-link-arg-bin=allkey=/STACK:4194304");
        let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap())
            .join("packaging")
            .join("windows")
            .join("allkey.manifest");
        println!("cargo:rustc-link-arg-bin=allkey=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-bin=allkey=/MANIFESTINPUT:{}",
            manifest.display()
        );
    }
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }

    println!("cargo:rerun-if-env-changed=DEVELOPER_DIR");
    println!("cargo:rerun-if-env-changed=SDKROOT");

    // Link CryptoKit into the CLI without shipping a helper or running a Swift interpreter.
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let swiftc = xcrun(&["--find", "swiftc"]);
    let target = match env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
        "aarch64" => "arm64-apple-macosx11.0",
        "x86_64" => "x86_64-apple-macosx10.15",
        arch => panic!("Unsupported macOS architecture: {arch}"),
    };
    let sdk = xcrun(&["--sdk", "macosx", "--show-sdk-path"]);
    let status = Command::new(&swiftc)
        .arg("-sdk")
        .arg(&sdk)
        .args([
            "-parse-as-library",
            "-emit-library",
            "-static",
            "-O",
            "-target",
            target,
            "-module-name",
            "AllkeyDevice",
            "src/device/macos.swift",
            "-o",
        ])
        .arg(out.join("liballkey_device.a"))
        .status()
        .expect("swiftc");
    assert!(
        status.success(),
        "Failed to compile macOS device authorization"
    );

    let toolchain = swiftc.parent().unwrap().parent().unwrap();
    for dir in [
        out,
        toolchain.join("lib/swift/macosx"),
        sdk.join("usr/lib/swift"),
    ] {
        println!("cargo:rustc-link-search=native={}", dir.display());
    }
    println!("cargo:rustc-link-lib=static=allkey_device");
}
