# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through GitHub's **Security Advisories** feature (**Security → Advisories → Report a vulnerability**) on this repository. Include:

- Affected component or crate (e.g. `kablo-crypto`, `kablo-daemon`, `kablo-platform-windows`, installer scripts)
- Steps to reproduce or proof of concept
- Expected vs. actual security boundary behavior

## Security Design & Threat Model

Kablo is built as a host-only P2P virtual LAN (`10.99.0.0/16`, `ip_forward=0`) with strict privilege separation and fail-closed defaults:

- **Handshake & Transport:** `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s` with stateless HMAC cookies, ephemeral replay LRU, and RFC 6479 sliding window.
- **Unsafe Boundary:** `#![forbid(unsafe_code)]` across all crates except isolated OS FFI in `crates/platform-linux` and `crates/platform-windows`.
- **Host Isolation:** Default-deny inbound ports, no default-route or DNS changes, and immediate capability dropping after TUN setup on Linux.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full threat matrix and trust boundaries.
