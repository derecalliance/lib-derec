// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Sets the install name of the macOS shared library.
//!
//! A macOS shared library records a name for itself. Unless the link sets
//! one, the linker records the path the file is written to, which names the
//! account that built it and keeps two machines from building identical
//! files. The SDKs ship the library as `libderec_library.dylib` and load it
//! by the path they write it to, so `@rpath/libderec_library.dylib` is the
//! name a program linking it would also expect.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-install_name,@rpath/libderec_library.dylib");
    }
}
