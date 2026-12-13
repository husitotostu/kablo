# Kablo Threat and Mitigation Matrix

| Threat | Applicable assets | Required mitigation | Owning module |
|---|---|---|---|
| Network MITM replay/delay/modification | Handshake and transport | Noise XXpsk3, PSK, stateless cookie, timestamp, ephemeral replay LRU, RFC 6479 anti-replay, `0x04` AEAD | `crypto`, `transport` |
| Malicious DHT nodes / bots | Discovery and peer candidates | Rotating HMAC-derived hash, public bootstrap nodes, implied_port=1, bogon/SSRF filter, 32-candidate limit | `dht` |
| UDP scanners / CPU and memory flood | Demux, pending handshakes | Fixed-length parsing, exact type routing, 64 pending cap, 5s timeout, load cookie | `transport`, `dht` |
| Malicious peer virtual-IP spoofing | Virtual packet source | Deterministic assignment, cryptokey routing, strict IPv4/IPv6 source validation | `tun`, `transport` |
| Malicious peer broadcast storm | TUN ingress and peer fan-out | Broadcast only from local TUN, no tunnel re-fanout, per-peer packet/byte rate limit | `tun`, `transport` |
| Local host service pivot | LAN packet destinations | Default-deny optional port filter; sensitive SSH/SMB/RDP ports blocked by default | `daemon`, `tun` |
| Local privilege escalation | UI/daemon IPC, TUN setup | Unprivileged UI, SO_PEERCRED/DACL, drop all capabilities after setup, no unsafe UI/IPC | `daemon`, `tun`, `cli` |
| Secret disclosure | Room/password/PSK/session keys | Zeroize all secret types, Argon2id/HKDF separation, no secret logs or plaintext disk storage | `crypto`, `daemon` |
| Weak room password | Room secret derivation | Minimum 12 characters or entropy policy, Argon2id 64 MiB/t=3/p=1 | `crypto` |
| Deterministic virtual-IP collision | Peer identity/addressing | BLAKE2s static key, reserve excluded addresses, increment address for numeric collision | `crypto`, `tun` |
| Replay of ephemeral handshake | Handshake | 4096-entry TTL LRU, exact 65-byte check, +/-30-second timestamp window | `transport`, `crypto` |
| Half-open handshake exhaustion | Session table | 64-entry cap, 5-second lifetime, cookie activation | `transport` |
| DHT response amplification | Exit UDP traffic | `get_peers` cap 32, /24 or /48 token bucket, global token bucket | `dht` |
| Bogon/loopback/private DHT candidate | Host/hosted services | Mandatory IP and port reject filters before contact | `dht` |
| Session key overuse | Transport | Rekey at 120s or 2^28 packets; remove at 180s overdue | `transport`, `crypto` |
| NAT stale session / dead peer | Availability | 25s keepalive, 90s peer timeout | `transport` |
| Split IP/packet buffer mismatch | TUN/security | Version/IHL/length validation, source-spoof check, MTU and MSS clamp | `tun` |
| Default route/DNS mutation | Host network | Route only 10.99.0.0/16; never alter default gateway, DNS, or IP forwarding | `tun`, `daemon` |
| Malicious or malformed FFI | Kernel boundary | Unsafe confined strictly to `platform-linux` and `platform-windows`; `#![forbid(unsafe_code)]` in all other crates | `platform-linux`, `platform-windows` |
