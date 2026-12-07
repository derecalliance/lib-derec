# derec-interop

The C ABI and the WebAssembly bindings that the DeRec SDKs for other languages
are built from:

- the C ABI (`--features ffi`) behind the .NET, Go and React Native SDKs;
- the `wasm-bindgen` exports behind the `@derec-alliance/nodejs` and
  `@derec-alliance/web` packages;
- the DTOs and the event and pending-action codecs both share.

The protocol itself is [`derec-library`](../library); this crate only
marshals to and from it. It is not published to crates.io and is not meant to
be used as a Rust dependency.

`make all` (run from `library/`) builds every SDK package from this crate. The
artifacts keep the `derec_library` file names the SDKs load
(`libderec_library.{dylib,so,a}`, `derec_library_bg.wasm`, …).
