// SPDX-License-Identifier: GPL-2.0-only
use std::{env, path::PathBuf, process::Command};

fn pkg(flag: &str) -> String {
    let output = Command::new("pkg-config")
        .args([flag, "ext2fs"])
        .output()
        .expect("install pkg-config");
    assert!(
        output.status.success(),
        "libext2fs-dev required: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("pkg-config output")
}

fn main() {
    println!("cargo:rustc-check-cfg=cfg(e4gr_qemu)");
    println!("cargo:rustc-check-cfg=cfg(e4gr_device)");
    println!("cargo:rustc-check-cfg=cfg(e4gr_v6)");
    // Keep the guest controller's device allowlist independent of Cargo features.
    if env::var_os("CARGO_FEATURE_DEVICE").is_some() && env::var_os("CARGO_CFG_E4GR_QEMU").is_none()
    {
        println!("cargo:rustc-cfg=e4gr_device");
        if env::var_os("CARGO_FEATURE_DEVICE_V6").is_some() {
            println!("cargo:rustc-cfg=e4gr_v6");
        }
    }
    println!("cargo:rustc-check-cfg=cfg(e4gr_manifest_profile)");
    println!("cargo:rerun-if-changed=native/ext4.c");
    println!("cargo:rerun-if-changed=native/view.c");
    for var in ["CC", "AR", "PKG_CONFIG_PATH", "PKG_CONFIG_LIBDIR"] {
        println!("cargo:rerun-if-env-changed={var}");
    }
    let dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let objects = [dir.join("ext4.o"), dir.join("view.o")];
    let cc = env::var_os("CC").unwrap_or_else(|| "cc".into());
    let ar = env::var_os("AR").unwrap_or_else(|| "ar".into());
    // The journal verifier needs view.o for tests and the optional converter.
    for (source, obj) in ["native/ext4.c", "native/view.c"].into_iter().zip(&objects) {
        assert!(
            Command::new(&cc)
                .args(["-std=gnu11", "-Wall", "-Wextra", "-O2", "-fPIC"])
                .args(pkg("--cflags").split_whitespace())
                .args(["-c", source, "-o"])
                .arg(obj)
                .status()
                .expect("C compiler")
                .success()
        );
    }
    assert!(
        Command::new(ar)
            .arg("crs")
            .arg(dir.join("libadapter.a"))
            .args(objects)
            .status()
            .expect("archiver")
            .success()
    );
    println!("cargo:rustc-link-search=native={}", dir.display());
    println!("cargo:rustc-link-lib=static=adapter");
    for flag in pkg("--libs").split_whitespace() {
        if let Some(path) = flag.strip_prefix("-L") {
            println!("cargo:rustc-link-search=native={path}");
        } else if let Some(lib) = flag.strip_prefix("-l") {
            println!("cargo:rustc-link-lib={lib}");
        } else {
            println!("cargo:rustc-link-arg={flag}");
        }
    }
}
