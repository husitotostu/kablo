# Kablo Documentation

**Kablo** is a Rust host-only peer-to-peer virtual LAN (`10.99.0.0/16`, `ip_forward=0`) designed for local multiplayer gaming between consenting devices on Linux and Windows.

> [!NOTE]
> This project was built with AI assistance and may contain bugs or unverified platform edge cases. Use at your own discretion and report problems via GitHub Issues or [SECURITY.md](../SECURITY.md).

## Core Design Principles

- **Host-only virtual network:** Routes only `10.99.0.0/16` through the virtual interface (`kablo0` on Linux, Wintun adapter on Windows). It never modifies the default gateway, DNS settings, or OS IP forwarding (`ip_forward=0`).
- **Mutual authentication & TOFU:** Room peers authenticate with a shared room name + password (≥ 12 characters) using `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s` and Trust-On-First-Use (TOFU) peer approval.
- **Fail-closed & silent drop:** Invalid UDP packets, failed handshakes, oversized IPC frames, and unapproved traffic are dropped silently with zero state allocated. Inbound game ports are **default-deny** until explicitly allowed.
- **Least privilege & memory safety:** Business logic, crypto, protocol, DHT, transport, TUN policy, daemon, CLI, and GUI enforce `#![forbid(unsafe_code)]`. `unsafe` FFI is isolated strictly inside `platform-linux` and `platform-windows`. Room passwords, PSKs, session keys, and DHT tokens are held in `Zeroizing<T>` memory and never written to disk or logs.
- **On-demand service:** The privileged daemon starts only when needed (when `kablo-gui` opens) and stops cleanly on explicit exit; it is never enabled at boot.

## High-Level Data Flow

```text
  kablo-gui / kablo (unprivileged user process)
         │
         │  Linux: Unix socket (0660) + SO_PEERCRED
         │  Windows: Named Pipe + SDDL + PIPE_REJECT_REMOTE_CLIENTS
         ▼
  kablo-daemon (unprivileged after TUN setup; zero Linux capabilities)
    ├── DHT discovery (shared UDP socket, bogon/rate-limited)
    ├── Noise XXpsk3 + 30-byte stateless cookie (encrypted UDP transport)
    └── TUN / Wintun (10.99.0.0/16 host-only, MTU 1280–1360, MSS clamping)
```

## Documentation Index

| Document | Contents |
|---|---|
| [CODEBASE.md](CODEBASE.md) | Repository layout, all 10 workspace crates, binaries, and `deploy/` |
| [INSTALL_AND_USAGE.md](INSTALL_AND_USAGE.md) | Building, packaging, installing, verifying, and using Kablo on Linux & Windows |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Trust boundaries, crate responsibilities, key lifecycle, and virtual IP addressing |
| [PROTOCOL.md](PROTOCOL.md) | Wire formats (`0x01`–`0x05`), UDP demux, Noise `XXpsk3`, stateless cookie, and rekey limits |
| [STATE_MACHINE.md](STATE_MACHINE.md) | Handshake states, glare resolution, and UDP routing state machine |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Threat matrix, required mitigations, and owning crates |
| [KNOWN_ISSUES.md](KNOWN_ISSUES.md) | Fixed defects, remaining limitations, and verification commands |
