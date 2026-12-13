# Contributing to Kablo

Thanks for helping improve Kablo. Please review the architecture and design invariants before opening a pull request.

## Environment Setup

Check your local toolchain and dependencies:

```sh
./build doctor
```

On Windows, install Rust (`>= 1.85`) from [rustup.rs](https://rustup.rs) and use `build.bat`.

## Engineering Invariants

1. **No `unsafe` outside platform crates:** Keep `#![forbid(unsafe_code)]` on all crates except `kablo-platform-linux` and `kablo-platform-windows`.
2. **File size limit:** Keep every Rust source file under `crates/*/src/` at or below 400 lines.
3. **Protocol & crypto stability:** Keep `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s`, domain-separated Argon2id/HKDF key derivation, `Zeroizing<T>` secret handling, and silent drop on invalid UDP frames.
4. **Host-only scope:** Never alter the host default gateway, DNS configuration, or `ip_forward`.

## Required Checks Before Opening a PR

Linux:

```sh
./build check
./build test
bash -n build deploy/linux/*.sh
desktop-file-validate deploy/linux/kablo.desktop
```

Windows:

```bat
build.bat check
build.bat test
```

If you modify `deploy/windows/install.ps1`, make sure `cargo test -p kablo-platform-windows --lib` passes (it verifies the pinned Wintun SHA-256 hash, SID ACLs, and `owner.sid` creation).
