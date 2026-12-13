# Known Issues and Fix Log

Last reviewed: 2026-12-13

## Fixed / Changed

1. **`./build uninstall` failed when invoked with `sudo`**
   - Cause: `build` rejected every root invocation before it parsed the command.
   - Fix: the privilege guard now allows `sudo ./build uninstall` and the uninstall case avoids a redundant second `sudo`.

2. **Linux uninstaller left stale system state**
   - `deploy/linux/uninstall.sh` now removes the `multi-user.target.wants` unit link, `/run/kablo`, resets the failed unit state, and deletes a stale `kablo0` interface.
   - It still preserves `/var/lib/kablo` and the `kablo` service user/group on purpose so identity and peer trust data remain readable.

3. **Windows installer ACL test was failing**
   - `deploy/windows/install.ps1` used localizable account names instead of well-known SIDs.
   - ACLs now use `*S-1-5-18`, `*S-1-5-32-544`, and `*S-1-5-32-545`.

4. **Windows per-user Named Pipe restriction was never active**
   - The daemon reads `%ProgramData%\Kablo\owner.sid`, but the installer did not create it.
   - The installer now writes the installing user's SID there, and the platform test checks it.

5. **Strict Clippy check failed on test-only indexing and `expect` calls**
   - Added test-scoped `allow(clippy::indexing_slicing)` and `allow(clippy::expect_used)` where assertions intentionally index/panic on failure.

6. **Linux application and tray icon were missing**
   - `kablo.desktop` had no `Icon=` entry and the installer never installed an icon theme file.
   - The Wayland window app id was the executable name (`kablo-gui`), not `kablo`, so KDE/GNOME could not associate the window and taskbar entry with `kablo.desktop`.
   - The tray only exposed `icon_name`, with no embedded pixmap fallback.
   - Added `deploy/linux/kablo.png`, `Icon=kablo`, icon installation/uninstallation and cache refresh, `with_app_id("kablo")` on Linux, and an ARGB `icon_pixmap` for the tray.

7. **Documentation did not match the code**
   - Removed the nonexistent `kablo.sh` reference and the stale TUI reference.
   - Corrected the DHT lookup hash description to HMAC-SHA256.
   - Documented the initiator `Provisional` handshake state.
   - Removed an install-time menu-refresh claim that the installer never performed.
   - Documented the Linux icon, Wayland app id, and updated uninstall scope.

8. **Ready-made game port presets were removed**
   - The Ports tab no longer offers quick game profiles that silently add ports.
   - Only explicit manual TCP/UDP entries are accepted; the daemon's default-deny policy is unchanged.

9. **Linux uninstall could not perform a full purge**
   - The default uninstall intentionally preserved `/var/lib/kablo` and the `kablo` user/group, with no supported way to remove them.
   - Added `./build uninstall --purge` (and `uninstall.sh --purge`) to delete the state directory and service user/group.
   - Argument parsing now supports `--help` without root and rejects unknown options.

10. **Daemon, CLI, GUI, and Windows packaging hardening**
    - Made rekey UDP sends and Linux IPC `accept()` resilient to transient OS errors, added a 10s closing grace window for TCP `FIN` flows, protected active `Trusted` sessions against `SocketAddr` overwrites, marked newly verified DHT nodes dirty for cache persistence, lowered `PeerInfo` retry interval to 2s, cleared `should_shutdown` on room join, and fixed IPv6 TCP MSS clamping (`1300`).
    - Replaced the unserviced Windows Named Pipe anchor with `PipeListener`, fixed `KabloService` clean-stop SCM exit code, added Windows single-instance focus-event sync, fixed GUI deferred-exit watchdog timing, and embedded a multi-resolution `kablo.ico` into `kablo-gui.exe` and the Start Menu shortcut.
    - Fixed `KABLO_SOCKET` casing, installed `/usr/local/bin/kablo-verify` and `/usr/local/bin/kablo-uninstall`, copied `kablo.exe` + `uninstall.ps1` + `kablo.ico` on Windows, and updated `./build` and `build.bat` with `doctor`, `dev`, `check` (strict Linux + Windows `--all-targets`), and `test`.

## Known Limitations

1. **Linux install layout is fixed**
   - The installer and uninstaller only support binaries in `/usr/local/bin`, units in `/etc/systemd/system`, and the Polkit rule in `/etc/polkit-1/rules.d`.
   - Custom install prefixes are not supported.

2. **Privileged platform paths require target-machine verification**
   - Real Linux TUN/route/capability startup and real Windows Service/Wintun installation require verification on target hosts.
   - Loopback integration tests, strict Linux & Windows (`x86_64-pc-windows-gnu --all-targets`) clippy, and Windows COFF icon embedding pass.

## Verification

```sh
cargo test --locked --workspace
./build check
./build
bash -n build deploy/linux/*.sh
desktop-file-validate deploy/linux/kablo.desktop
systemd-analyze verify deploy/linux/kablo.service
```
