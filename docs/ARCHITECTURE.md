# Kablo Architecture

## Components

```text
CLI/GUI (unprivileged)
        |
        | Unix SO_PEERCRED / restricted Windows Named Pipe
        v
+---------------------+
| daemon              |
| - policy / IPC      |
| - room state        |
| - session registry  |
+----------+----------+
           |
  +--------+--------+----------------+
  |                 |                |
  v                 v                v
DHT/transport     Noise sessions    TUN/Wintun
(UDP socket)      (data plane)      (TUN only)
```

## Trust Boundaries

1. **User interface boundary:** UI processes are untrusted relative to the
   daemon. IPC requests are allowlisted and validated before use.
2. **Local IPC boundary:** Linux validates `SO_PEERCRED`; Windows validates the
   restricted DACL and daemon-originated Named Pipe identity.
3. **Network boundary:** UDP packets are demultiplexed before KRPC or VPN
   parsing. All candidates and peer traffic pass independent policy checks.
4. **Cryptographic boundary:** handshake and transport keys never cross process
   memory outside the daemon/TUN worker; secret types are `Zeroizing<T>`.
5. **Kernel boundary:** only the isolated daemon receives network capabilities
   during startup; OS FFI is confined strictly to `platform-linux` and
   `platform-windows`.

## Workspace Crates

| Crate | Responsibility |
|---|---|
| `protocol` | Binary packet offsets, parse limits, and shared constants |
| `crypto` | Argon2id/HKDF/DHT derivation, Noise `XXpsk3` integration, virtual IP derivation |
| `dht` | Strict Bencode/KRPC parsing, rotating discovery, bogon/IPv6-mapped filtering, rate limits |
| `transport` | Ephemeral replay LRU, RFC 6479 sliding window, rekey/timeout thresholds |
| `tun` | IPv4/IPv6 validation, cryptokey source checks, MSS clamping, broadcast/port policy |
| `platform-linux` | Linux `/dev/net/tun` FFI, `SO_PEERCRED`, capability dropping |
| `platform-windows` | Verified Wintun FFI, `10.99.0.0/16` route setup, hardened Named Pipes, Windows Service host |
| `daemon` | Network runtime, Noise handshakes, IPC server, TOFU peer/identity storage |
| `cli` | Unprivileged CLI client (`kablo`) |
| `gui` | Unprivileged desktop GUI (`kablo-gui`), tray lifecycle, on-demand service control |

Only `platform-linux` and `platform-windows` contain isolated `unsafe` FFI;
all other crates enforce `#![forbid(unsafe_code)]`.

## Key Lifecycle

Room secrets exist only in memory as `Zeroizing<T>` values:

1. Validate room-name/password input; require at least 12 characters or an
   equivalent entropy policy.
2. Compute `Salt = SHA256("kablo-v1-salt" || utf8(room_name))`.
3. Derive `RoomSecret` with Argon2id(password, Salt, m=65536 KiB, t=3,
   p=1, output=32 bytes).
4. Derive independent `AuthKey_PSK`, `Bep44Key`, and `DiscoveryKey` with
   HKDF-SHA256 using domain labels `kablo-v1-noise-psk`, `kablo-v1-bep44-enc`,
   and `kablo-v2-dht-discovery`; generate a random per-process
   `Zeroizing<[u8; 32]>` `CookieKey` from `OsRng`.
5. Compute hourly public DHT lookup identifiers with
   `Truncate160(HMAC-SHA256(DiscoveryKey, "kablo-v3-hmac-room-lookup" || be64(TimeSlot)))`
   so captured DHT lookups reveal neither the room name nor an offline password
   oracle.
6. Use `AuthKey_PSK` only in `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s` (mixed
   after all three DH exchanges to prevent offline guessing on captured Msg1).
7. Zeroize derived, handshake, session, and DHT token material when its scope ends.

No room name, password, room secret, PSK, or DHT token is sent as plaintext or
logged.

## Virtual Network Addressing

Virtual addresses use `10.99.0.0/16`. They are derived from the peer static
public key with BLAKE2s. The `.0.0`, `.0.1`, and `.255.255` host values are
excluded. Address collisions are resolved deterministically by incrementing
from the larger static public key. Transport plaintext source addresses are
validated against the peer's assigned address before forwarding to the TUN.
