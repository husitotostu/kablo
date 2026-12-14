# Build, Installation, and Usage Guide

## Linux

### One-Command Build & Install

```sh
./build install
```

All `./build` commands (defaults to fast thin-LTO builds; use `./build release` for fat-LTO):

| Command | Action |
|---|---|
| `./build` | Builds Linux binaries into `release/linux/` (uses `cargo-zigbuild` glibc 2.31 on x86_64 if installed, else local `cargo`; pass `--native` to force host `cargo`). |
| `./build dev` | Fast unoptimized debug build (`cargo build --locked --workspace`). |
| `./build windows` | Cross-compiles Windows x86_64 `.exe` binaries (`cargo-zigbuild`+`zig` or `mingw-w64`) into `release/windows/`. |
| `./build all` | Builds both Linux and Windows into `release/linux/` and `release/windows/`. |
| `./build release [linux\|windows\|all]` | Full fat-LTO release build (defaults to Linux + Windows when cross-toolchain is available). |
| `./build package [--container]` | Builds a self-verifying Linux `.run` bundle in `dist/`. |
| `./build install` | Builds Linux and installs via `sudo ./release/linux/setup.sh`. |
| `./build uninstall` | Removes binaries, systemd unit, desktop entry, icon, Polkit rule, and runtime state (preserves `/var/lib/kablo` and the `kablo` user/group). |
| `./build uninstall --purge` | Same as above, and also deletes `/var/lib/kablo` plus the `kablo` user/group (irreversible). |
| `./build doctor` | Checks Rust/Cargo version, Linux GUI dev libraries, and optional Windows cross-compile tools. |
| `./build check` | Runs `cargo fmt --check`, strict Linux clippy, and strict Windows cross-clippy (`--all-targets`). |
| `./build test` | Runs `cargo test --locked --workspace`. |
| `./build logs` | Follows live `kablo.service` logs via `journalctl`. |
| `./build clean` | Removes `release/` and `dist/`. |

### What Linux Installation Configures

- Installs `kablo`, `kablo-daemon`, and `kablo-gui` into `/usr/local/bin/`.
- Creates system user/group `kablo` and adds the invoking desktop user (`SUDO_USER`) to the `kablo` group.
- Installs `/etc/systemd/system/kablo.service` **on demand** (never enabled at boot, `Restart=on-failure`, `UMask=0077`, seccomp filter, `CAP_NET_ADMIN` dropped immediately after `kablo0` setup).
- Installs a narrow Polkit rule (`/etc/polkit-1/rules.d/50-kablo.rules`) allowing local active `kablo` group members to `start`/`stop` only `kablo.service` without repeated password prompts (with `pkexec` fallback).
- Installs `/usr/share/applications/kablo.desktop` (`Icon=kablo`) and `kablo.png` under `/usr/share/icons/hicolor/32x32/apps/`, then refreshes the desktop/icon caches when those tools are available.

---

## Windows

### Build & Package

1. On Windows with Rust/Cargo installed, run `build.bat` (fast `release-fast` default; use `build.bat release` for fat-LTO, `build.bat test`, or `build.bat check`) from the repository root.
   - Or cross-compile from Linux with `./build windows` (requires `cargo-zigbuild`+`zig` or `mingw-w64` + `rustup target add x86_64-pc-windows-gnu`).
2. Open `release\windows\` for the executables and installer/uninstaller scripts.

### Install & Uninstall

- **Single-file installer (recommended):** Double-click `dist\kablo-windows-x86_64-setup.exe` (self-verifying SHA-256 installer with UAC elevation, Start Menu shortcut, Settings → Installed Apps registration, and one-click Kablo launch). Supports `--silent` for automated installs.
- **Unpacked folder install:** Double-click `release\windows\install.bat` (prompts for UAC, locks `%ProgramFiles%\Kablo` and `%ProgramData%\Kablo` ACLs, records the installing user SID for per-user Named Pipe access, downloads and SHA-256-verifies `wintun.dll`, registers `KabloService` as Manual, adds the UDP inbound firewall rule for `kablo-daemon.exe`, registers in Installed Apps, and creates a Start Menu shortcut).
- **Uninstall:** Uninstall from **Windows Settings → Installed Apps**, run `kablo uninstall`, or double-click `release\windows\uninstall.bat` (preserves `%ProgramData%\Kablo`).

---

## Using Kablo

1. **Launch:** Open **Kablo** from your application menu / Start Menu (or run `kablo-gui`). The GUI starts the background service automatically on demand.
2. **Create or Join a Room:**
   - Enter a room name (non-empty, ≤ 128 bytes, no control characters) and a shared password (≥ 12 characters; masked by default and kept only in `Zeroizing` memory).
   - Click **Oda Oluştur** or **Odaya Katıl**.
   - Use **Kopyala** to copy valid typed or active room credentials to the clipboard for friends.
   - Optionally supply a direct peer `IP:Port` in the advanced field to skip DHT discovery.
3. **Approve Peers (TOFU):** Open the **Eşler** tab and click **Güven (Onayla)** for each friend's fingerprint (or **İptal Et (Engelle)** to revoke).
4. **Allow Game Ports:** Inbound traffic is **default-deny**. Open **Oyun Portları**, choose TCP or UDP, type the port, and click **Port ekle**. Add only the ports your LAN game requires; there are no preset game profiles. Sensitive ports (`22`, `445`, `3389`) require explicit confirmation.
5. **Tray & Clean Exit:** Clicking the window `X` hides Kablo to the system tray while keeping the room active. Clicking **Çıkış** (in the UI or tray menu) leaves the room, wipes all in-memory secrets, shuts down the idle daemon cleanly, and exits.
