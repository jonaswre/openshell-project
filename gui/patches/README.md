Local patches of third-party crates, applied with `[patch.crates-io]` in `../Cargo.toml`.

- `xattr/`: xattr 0.2.3 (MIT/Apache-2.0) with `ENOATTR` defined as `libc::ENODATA`
  on Linux and Android (`src/sys/mod.rs`), because libc 0.2.190 removed
  `libc::ENOATTR` there. Drop it once gpui no longer depends on xattr 0.2.
