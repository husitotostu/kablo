# Codebase & Directory Guide

Kablo is organized as a 10-crate Cargo workspace (Rust edition 2021, MSRV `1.85`). Every source file under `crates/*/src/` is kept at or below 400 lines.

## Repository Layout

```text
kablo/
├── Cargo.toml / Cargo.lock     # Workspace manifest, release hardening profile
├── .cargo/config.toml          # Linker hardening flags (Linux RELRO/PIE/NX, Windows CFG/DEP/ASLR)
├── build                       # Linux build/install/test helper (outputs to release/)
├── build.bat                   # Windows build helper (outputs to release\)
├── README.md                   # Quick start
├── docs/                       # Project documentation (this folder)
├── crates/                     # 10 Rust workspace crates
├── deploy/
│   ├── linux/                  # systemd unit, desktop entry, icon, install/uninstall/package/verify scripts
│   └── windows/                # install.ps1, uninstall.ps1, kablo.ico, double-click UAC install.bat / uninstall.bat
└── release/                    # Gitignored compiled Linux and Windows binaries
```

## Workspace Crates

| Crate | Kind | `unsafe` Policy | Responsibility |
|---|---|---|---|
| `crates/protocol` (`kablo-protocol`) | lib | `#![forbid(unsafe_code)]` | Fixed packet offsets, lengths, constants, and UDP first-byte demux |
| `crates/crypto` (`kablo-crypto`) | lib | `#![forbid(unsafe_code)]` | Argon2id room derivation, HKDF separation, `Noise_XXpsk3`, glare ordering, virtual IP derivation, `Zeroizing` key types |
| `crates/dht` (`kablo-dht`) | lib | `#![forbid(unsafe_code)]` | Strict Bencode parser, Mainline DHT KRPC (`get_peers`, `announce_peer`), IPv4-mapped IPv6 normalization, bogon/port filters, subnet rate limiter |
| `crates/transport` (`kablo-transport`) | lib | `#![forbid(unsafe_code)]` | Ephemeral replay LRU (4096 entries), RFC 6479 2048-bit replay window, rekey/timeout thresholds |
| `crates/tun` (`kablo-tun`) | lib | `#![forbid(unsafe_code)]` | IPv4/IPv6 packet validation, cryptokey source checks, TCP MSS clamping, broadcast/relay limits, default-deny inbound port firewall |
| `crates/platform-linux` (`kablo-platform-linux`) | lib | Isolated FFI | Linux `/dev/net/tun` `ioctl`, `SO_PEERCRED` + supplementary group lookup, capability dropping + verification |
| `crates/platform-windows` (`kablo-platform-windows`) | lib + bin (`kablo-service`) | Isolated FFI | Verified `wintun.dll` loading (reparse check + SHA-256 + `LOAD_LIBRARY_SEARCH_APPLICATION_DIR`), `10.99.0.0/16` IP/route setup, hardened Named Pipes (`FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, SDDL), Windows Service host |
| `crates/daemon` (`kablo-daemon`) | lib + bin (`kablo-daemon`) | `#![forbid(unsafe_code)]` | Runtime event loop, Noise handshakes, data plane, DHT loop/cache (`O_NOFOLLOW`), IPC control server, identity & TOFU peer storage |
| `crates/cli` (`kablo`) | bin (`kablo`) | `#![forbid(unsafe_code)]` | Unprivileged command-line client for status, peer trust/revoke, and port control |
| `crates/gui` (`kablo-gui`) | bin (`kablo-gui`) | `#![forbid(unsafe_code)]` | Desktop GUI (`eframe`/`egui`), system tray minimize-to-tray, on-demand service start/stop, user-defined room create/join/copy |

## Binaries Produced

| Binary | Platform | Purpose |
|---|---|---|
| `kablo-daemon` | Linux, Windows | Virtual LAN daemon (TUN/Wintun, Noise sessions, DHT, IPC server) |
| `kablo-gui` | Linux, Windows | Desktop application (manages room, peers, game ports, security counters, and on-demand daemon lifecycle) |
| `kablo` | Linux, Windows | Unprivileged CLI client |
| `kablo-service` | Windows | Windows Service Control Manager wrapper for `KabloService` |

## Key Internal Modules

- **`crates/daemon/src/runtime/`:** `mod.rs` (state & `Drop` cleanup), `event_loop.rs` (select loop, packet pool, UDP receive workers), `lifecycle.rs` (room join/leave/idle shutdown), `handshake.rs` (`XXpsk3` handshake driver), `cookie.rs` (stateless HMAC cookie), `provisional.rs` (initiator sessions pending responder proof), `session.rs` (active session management), `peer_meta.rs` (encrypted hostname/OS exchange and RTT probes), `flows.rs` (NAT flow tracking), `data_plane.rs` (TUN ↔ UDP forwarding), `dht_loop.rs` (Mainline DHT queries & `Zeroizing` tokens), `dht_cache.rs` (symlink-safe atomic cache).
- **`crates/daemon/src/storage/`:** `identity.rs` (atomic `0600` identity creation), `peers.rs` (TOFU trust/revocation store), `fs_ops.rs` (strict permission/symlink checks).
- **`crates/gui/src/`:** `app.rs` (lifecycle, tray, clean exit), `panels.rs` (Room, Peers, Game Ports, Security tabs), `actions.rs` (IPC actions & fail-closed secret handling), `room.rs` (user-defined room/password validation & `Zeroizing` clipboard), `poller.rs` (adaptive status refresh), `presets.rs` (status badges and fingerprint formatting), `single_instance.rs`, `ipc.rs`, `service.rs`, `tray.rs`, plus `build.rs` (embeds `assets/kablo.ico` into `kablo-gui.exe` on Windows).

## Release Hardening

`Cargo.toml` sets `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`, and `overflow-checks = true`. `.cargo/config.toml` enables Full RELRO + PIE + NX on Linux and `/DYNAMICBASE`, `/NXCOMPAT`, `/HIGHENTROPYVA`, and Control Flow Guard on Windows.
