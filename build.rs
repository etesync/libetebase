// SPDX-FileCopyrightText: © 2020 EteSync Authors
// SPDX-License-Identifier: LGPL-2.1-only

extern crate cbindgen;

use std::env;

fn main() {
    let crate_dir = env::var("CARGO_MANIFEST_DIR").unwrap();
    // cfg!() in a build script refers to the host, so check the target through cargo's env vars
    let target_family = env::var("CARGO_CFG_TARGET_FAMILY").unwrap_or_default();
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let is_apple = target_os == "macos" || target_os == "ios";
    if target_family.split(',').any(|x| x == "unix") && !is_apple {
        // Set soname for platforms other than Windows and Apple ones
        const VERSION_MAJOR: &str = env!("CARGO_PKG_VERSION_MAJOR");
        println!(
            "cargo:rustc-cdylib-link-arg=-Wl,-soname,libetebase.so.{}",
            VERSION_MAJOR
        );
    }
    match cbindgen::generate(crate_dir) {
        Ok(gen) => gen,
        Err(e) => match e {
            // Ignore syntax errors because those will be handled later on by cargo build.
            cbindgen::Error::ParseSyntaxError {
                crate_name: _,
                src_path: _,
                error: _,
            } => return,
            _ => panic!("{:?}", e),
        },
    }
    .write_to_file("target/etebase.h");
}
