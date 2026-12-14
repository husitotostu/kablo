<p align="center">
  <img src="docs/logo.png" alt="Kablo logo" width="112" height="112" />
</p>

<h1 align="center">Kablo</h1>

<p align="center">
  Host-only P2P virtual LAN (<code>10.99.0.0/16</code>, <code>ip_forward=0</code>) in Rust for Linux and Windows.<br/>
  Zero DNS or default-gateway changes · Noise <code>XXpsk3</code> · TOFU peer trust · On-demand daemon.
</p>

<p align="center">
  <a href="https://github.com/husitotostu/kablo/releases/latest"><img src="https://img.shields.io/github/v/release/husitotostu/kablo?label=release&color=0a845f" alt="Latest Release" /></a>
  <a href="https://github.com/husitotostu/kablo/actions/workflows/ci.yml"><img src="https://github.com/husitotostu/kablo/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/rust-1.85%2B-orange.svg" alt="Rust 1.85+" />
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows-lightgrey.svg" alt="Linux & Windows" />
</p>

---

The daemon starts on demand, configures only its `10.99.0.0/16` TUN/Wintun
route, drops privileges, and waits for a room to be joined over its
authenticated local IPC endpoint. It never changes DNS or the default route.

> [!NOTE]
> This project was built with AI assistance. Although tested and audited, it may
> still contain bugs, rough edges, or unverified platform edge cases. Review
> before using in sensitive environments and report issues via GitHub Issues
> (or Security Advisories for security findings).

## Quick Start (Linux)

Build and install in one command:

```sh
./build install
```

Common commands (`./build` defaults to fast thin-LTO builds; use `./build release` for fat-LTO):

```sh
./build            # Builds Linux binaries into release/linux/ (fast release-fast)
./build --native   # Forces host cargo build (skips zigbuild)
./build dev        # Fast unoptimized debug build
./build windows    # Cross-compiles Windows .exe binaries into release/windows/
./build all        # Builds both Linux and Windows into release/
./build release    # Full fat-LTO release build (Linux, plus Windows if cross-toolchain installed)
./build package    # Builds self-verifying Linux .run bundle in dist/
./build doctor     # Checks Rust toolchain, GUI dev libs, and cross-compile prerequisites
./build check      # Runs rustfmt + strict Linux & Windows clippy
./build test       # Runs cargo test --locked --workspace
./build logs       # Follows kablo.service logs
./build clean      # Removes release/ and dist/
./build uninstall  # Removes binaries, systemd service, desktop entry, and Polkit rule
```

Compiled releases are placed in `release/` and `dist/`:
- `release/linux/` — `setup.sh`, `uninstall.sh`, `verify.sh`, `kablo`, `kablo-daemon`, `kablo-gui`, `kablo.service`, `kablo.desktop`, `kablo.png`
- `release/windows/` — `install.bat`, `uninstall.bat`, `install.ps1`, `uninstall.ps1`, `kablo.ico`, `kablo.exe`, `kablo-daemon.exe`, `kablo-gui.exe`, `kablo-service.exe`
- `dist/kablo-windows-x86_64-setup.exe` — single-file 1-click Windows installer (self-verifying SHA-256 SFX with Start Menu + Installed Apps integration)

The installer creates the `kablo` service account/group, installs `kablo.service`
on demand (not enabled at boot), adds the invoking desktop user to the `kablo`
group. After logging out and back in
once (if newly added to `kablo`), launch **Kablo** from your application menu or
run `kablo-gui`.

## Quick Start (Windows)

**Prebuilt release (easiest):**
- Download `kablo-windows-x86_64-setup.exe` from [GitHub Releases](https://github.com/husitotostu/kablo/releases/latest) and double-click it (UAC prompt, installs to `%ProgramFiles%\Kablo`, verifies Wintun SHA-256, registers `KabloService`, adds Start Menu & Settings → Installed Apps entries, and offers to launch Kablo).

**Build from source (requires Rust/Cargo):**
1. Run `build.bat` (fast `release-fast` build; use `build.bat release` for fat-LTO, `build.bat test`, or `build.bat check`) from the repository root.
2. Double-click `dist\kablo-windows-x86_64-setup.exe` (or open `release\windows\` and double-click `install.bat`).

## Documentation

See the [`docs/`](docs/README.md) folder for the full project guide:
- [Project Overview & Index](docs/README.md)
- [Codebase & Crate Guide](docs/CODEBASE.md)
- [Build, Install & Usage Guide](docs/INSTALL_AND_USAGE.md)
- [Architecture](docs/ARCHITECTURE.md), [Binary Protocol](docs/PROTOCOL.md), [State Machine](docs/STATE_MACHINE.md), [Threat Model](docs/THREAT_MODEL.md), and [Known Issues](docs/KNOWN_ISSUES.md)

## Development Checks

```sh
./build check
./build test
```

## Contributing, Security & License

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md).
- **Security:** See [SECURITY.md](SECURITY.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
- **License:** [MIT](LICENSE).
