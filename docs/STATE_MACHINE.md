# Kablo State Machine

## Handshake States

```text
             valid new msg1
Idle ------------------------> Pending
  ^                                  |
  | timeout 5s / invalid / removal   | msg1 glare resolved
  +----------------------------------+----------------+
                                                     |
                                                     v
                                                Negotiating
                                                     |
                             initiator: valid msg2   |   responder: valid msg3
                                                     v
                                          Provisional (initiator only)
                                                     |
                          first valid AEAD frame from responder
                                                     v
                                                   Active
                                                     |
                              120s / 2^28 packets / |
                              explicit rekey        |
                                                     v
                                            RekeyPending
                                                     |
                               valid replacement handshake
                                                     v
                                                   Active
                                                     |
                              180s overdue / invalid
                                                     v
                                                  Removed
                                                     |
                                                     v
                                                    Idle
```

The responder becomes `Active` immediately after a valid `msg3`. The initiator
stages its derived keys in `Provisional` and only promotes them to `Active`
after receiving a valid AEAD-authenticated frame from the responder, which
proves the responder derived the same PSK. Provisionals expire after 5 seconds.

Maximum pending states: 64. A 65th pending state activates the cookie
mechanism or is silently rejected.

## UDP Packet State

```text
UDP receive
    |
    +-- first byte 0x64 -> DHT parser
    |
    +-- first byte 0x01..0x05 -> VPN parser
    |
    +-- everything else -> silent drop
```

## Glare Resolution

For simultaneous initiations:

1. Compare 32-byte ephemeral public keys as fixed-width unsigned byte strings
   in lexicographic order.
2. The peer with the numerically larger key remains `Initiator`.
3. The peer with the smaller key cancels its outbound attempt and becomes
   `Responder`.
4. The responder sends `0x02`; no duplicate or invalid state may emit a reply
   unless the corresponding receive validation succeeded.
