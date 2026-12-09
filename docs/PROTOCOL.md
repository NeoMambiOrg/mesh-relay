# Freedom Mesh relay protocol (v1)

The relay is an optional internet bridge. It forwards opaque, end-to-end
encrypted mesh packets between clients that cannot reach each other over BLE,
and keeps them in a mailbox while the recipient is offline. The relay never
decrypts payloads.

This document is shared with the client implementation, `RelayClient` in
[freedom-mesh](https://github.com/NeoMambiOrg/freedom-mesh). Any server that
follows it can be used with `RelayConfig(host = …)`.

## Addressing

| Key | Size | Algorithm | Purpose |
| --- | --- | --- | --- |
| `signing_priv` | 32 bytes (seed) | Ed25519 | Signs the REGISTER challenge |
| `signing_pub` | 32 bytes | Ed25519 | Stable public identity |
| `fingerprint` | 16 bytes | `SHA-256(signing_pub)[0..16]` | Relay address |

The relay addresses clients by **fingerprint**. Clients learn their contacts'
signing keys from signed ANNOUNCE packets or from a contact QR code.

The server **must** check that a declared fingerprint equals
`SHA-256(signing_pub)[0..16]`.

## Connection lifecycle

1. TLS 1.3, then an HTTP → WebSocket upgrade on `wss://<host>:443/v1/relay`
   (port and path are configurable in `RelayConfig`).
2. Server → client: `HELLO` with a 32-byte random nonce and the server time.
3. Client → server: `REGISTER` with its signing key, fingerprint, timestamp
   and a signature over the challenge.
4. The server verifies:
   - `fingerprint == SHA-256(signing_pub)[0..16]`,
   - `|client_ts - server_ts| < 60 s`,
   - the Ed25519 signature.
5. On success: `REGISTERED` with the number of pending mailbox messages,
   followed by their delivery. On failure: `ERROR`, then close (1008).
6. Loop: `SEND` / `DELIVER` / `ACK` / `PING` / `PONG`.

Timeouts: HELLO → REGISTER 15 s; REGISTERED expected within 10 s. The server
sends `PING` after 45 s of silence and closes the socket if no `PONG` arrives
within 30 s. **Clients never send `PING`.**

## Framing

Every WebSocket message is **binary**:

```
┌─────────┬────────────────────────────┬──────────────────────┐
│ type    │ body_len                   │ body                 │
│ 1 byte  │ 4 bytes, big-endian uint32 │ body_len bytes       │
└─────────┴────────────────────────────┴──────────────────────┘
```

`body_len ≤ 1 048 576` (1 MiB). Frames without a body have `body_len = 0`.

## Frame types

| `type` | Name | Direction | Body |
| --- | --- | --- | --- |
| `0x01` | HELLO | S → C | `version(1) ‖ nonce(32) ‖ server_ts_ms(8)` |
| `0x02` | REGISTER | C → S | `signing_pub(32) ‖ fingerprint(16) ‖ client_ts_ms(8) ‖ signature(64)` |
| `0x03` | REGISTERED | S → C | `status(1) ‖ pending_count(2)` |
| `0x04` | SEND | C → S | `dst_fingerprint(16) ‖ msg_id(16) ‖ payload` |
| `0x05` | DELIVER | S → C | `src_fingerprint(16) ‖ msg_id(16) ‖ server_recv_ts_ms(8) ‖ payload` |
| `0x06` | ACK | C → S | `msg_id(16)` |
| `0x07` | PING | S → C | empty |
| `0x08` | PONG | C → S | empty |
| `0xFF` | ERROR | S → C | `code(2) ‖ utf8_message` |

All integers are big-endian.

- `msg_id` is 16 raw bytes chosen by the sender. `RelayTransportAdapter`
  derives it from the mesh `packetId`, so the same packet sent over two paths
  is deduplicated by the server.
- `payload` is an encoded mesh packet (usually `NOISE_ENCRYPTED`). The server
  must treat it as opaque bytes.

### REGISTER signature

```
msg_to_sign = "neomambi-relay-v1\0" ‖ hello_nonce(32) ‖ client_ts_ms(8, BE) ‖ fingerprint(16)
signature   = Ed25519.sign(signing_priv, msg_to_sign)
```

The NUL-terminated domain separator keeps this signature from being valid in
any other context that uses the same key (mesh packets are signed with the
separate domain `"neomambi/pkt-sig/v1\0"`).

### Error codes

| Code | Name | Meaning |
| --- | --- | --- |
| 1 | unauthenticated | SEND before REGISTER |
| 2 | signature_invalid | Invalid REGISTER signature |
| 3 | timestamp_skew | `client_ts` outside ±60 s |
| 4 | fingerprint_mismatch | `fingerprint ≠ SHA-256(signing_pub)[0..16]` |
| 5 | payload_too_large | Body > 1 MiB |
| 6 | rate_limited | Rate limit exceeded (the client backs off without closing) |
| 7 | recipient_unknown | Recipient never registered (strict servers only) |
| 8 | malformed_frame | Broken header or length mismatch |
| 9 | protocol_version_unsupported | HELLO version not supported |
| 10 | internal | Server error; the client may retry |

## Mailbox semantics

- Messages for offline recipients are stored and delivered, oldest first, when
  the recipient registers.
- Delivery is **at least once**: the server redelivers until it receives an
  `ACK` for the `msg_id`. Clients deduplicate by `msg_id` and by the mesh
  packet's own deduplication.
- Servers should expire stored messages (the reference deployment uses 7 days)
  and cap each mailbox, dropping the oldest messages first.

## Privacy notes

The server learns sender and recipient fingerprints, message sizes and timing.
It cannot read content: private payloads are Noise-encrypted end to end.
Broadcast (recipient-less) mesh packets are never sent to the relay.

## Server behaviour (this implementation)

| Item | Value |
| --- | --- |
| Sessions per fingerprint | 1. A new REGISTER closes the older socket with status `4001` (replaced by a new session). |
| Mailbox TTL | 7 days (`RELAY_MAILBOX_TTL_DAYS`) |
| Mailbox cap | 1000 messages or 50 MiB per recipient, oldest dropped first |
| Duplicate `msg_id` for the same recipient | Stored once |
| Delivery on REGISTER | Oldest first, in batches of 200; the next batch after the previous one is acknowledged |
| SEND rate | 120 per minute and 5 MiB of payload per minute per fingerprint (`ERROR 6`, socket stays open) |
| ACK rate | 600 per minute per fingerprint |
| New connections | 60 per minute per client IP (HTTP 429 before the upgrade) |
| HELLO without REGISTER | Socket closed after 15 s; more than 10 per minute from one IP bans it for 5 minutes |
| Recipient never seen | Accepted and queued (no strict mode, so the server cannot be used to test whether a fingerprint exists) |
| Online presence endpoint | Not offered, for the same reason |
