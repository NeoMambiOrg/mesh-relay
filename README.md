# mesh-relay

The internet relay of [Freedom Mesh](https://github.com/NeoMambiOrg/freedom-mesh)
and [Neo Mambí Mesh Chat](https://github.com/NeoMambiOrg/mesh-chat).

Mesh Chat works without internet: phones talk to each other over a Bluetooth LE
mesh. When two people are out of Bluetooth range but both have internet, the
relay carries their messages instead, and keeps them in a mailbox while the
recipient is offline.

The relay is a **pass-through for encrypted bytes**. Private messages are
end-to-end encrypted with the Noise protocol before they reach it; the relay
cannot read them, and it has no accounts, phone numbers or e-mail addresses —
clients are identified only by a fingerprint of their public signing key.

Neo Mambí runs a public instance at `wss://relay.chat.neomambi.com/v1/relay`.
Anyone can run their own.

## Features

- Protocol v1 of the Freedom Mesh relay ([docs/PROTOCOL.md](docs/PROTOCOL.md)),
  wire-compatible with `RelayClient` in freedom-mesh.
- Ed25519 challenge-response authentication with a ±60 s clock window; the
  declared fingerprint must match the key.
- Durable store-and-forward mailbox (a single bbolt file): ordered, deduplicated
  by message id, at-least-once delivery until the recipient acknowledges, 7-day
  expiry, per-recipient caps.
- Rate limits per fingerprint and per client IP, temporary bans for clients that
  never finish the handshake, one live session per fingerprint.
- No payload, fingerprint or IP address is ever logged. Rate limiting keys are
  salted hashes kept only in memory.
- Health, readiness and token-protected JSON metrics.
- A single static binary or a ~30 MB container image.

## Run it

### Container

```sh
docker run -d --name mesh-relay -p 8080:8080 -v mesh-relay-data:/data \
  ghcr.io/neomambiorg/mesh-relay:latest
```

Put it behind a TLS-terminating proxy (Traefik, Caddy, nginx) that forwards
WebSocket upgrades, and set `RELAY_TRUST_PROXY=true` so rate limits use the
client address from `X-Forwarded-For`.

### Binary

Download a binary from the [releases](https://github.com/NeoMambiOrg/mesh-relay/releases)
or build it:

```sh
go build -o mesh-relay ./cmd/mesh-relay
./mesh-relay -addr :8080 -data ./data
```

### Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `RELAY_ADDR` | `:8080` | Listen address |
| `RELAY_DATA_DIR` | `./data` (`/data` in the image) | Directory of `mailbox.db` |
| `RELAY_TRUST_PROXY` | `false` | Use `X-Forwarded-For` / `X-Real-IP` for per-IP limits |
| `RELAY_MAILBOX_TTL_DAYS` | `7` | Days a queued message is kept |
| `RELAY_MAILBOX_MAX_MESSAGES` | `1000` | Messages kept per recipient |
| `RELAY_MAILBOX_MAX_MIB` | `50` | Payload MiB kept per recipient |
| `RELAY_SENDS_PER_MIN` | `120` | SEND frames per minute per fingerprint |
| `RELAY_CONNS_PER_IP_PER_MIN` | `60` | New connections per minute per IP |
| `RELAY_METRICS_TOKEN` | empty | Enables `GET /v1/metrics` with `Authorization: Bearer <token>` |
| `RELAY_LOG_LEVEL` | `info` | `debug` for more detail (still no payloads or identifiers) |

### Endpoints

| Path | Purpose |
| --- | --- |
| `GET /v1/relay` | The WebSocket |
| `GET /v1/health` | Liveness |
| `GET /v1/ready` | Readiness (the mailbox database answers) |
| `GET /v1/metrics` | Counters and mailbox totals, only with `RELAY_METRICS_TOKEN` |

### Check a deployment

```sh
go run ./cmd/mesh-relay-probe wss://relay.example.org/v1/relay
```

Two throwaway identities register, exchange one message through the mailbox
and one live, and acknowledge them.

### Use it from an app

```kotlin
val relay = RelayClient(
    config = RelayConfig(host = "relay.example.org"),
    httpClient = httpClient, // Ktor with WebSockets
    reachability = reachability,
    signingSeedProvider = { identity.signingSeed },
    signingPubProvider = { identity.signingPublicKey },
    scope = scope,
)
```

## Threat model

The relay operator, or anyone who compromises the server, **can** see which
fingerprints talk to each other, when, and how much. They **cannot** read
private messages (Noise end to end), impersonate a fingerprint without its
private key, or make a client accept a forged message: payloads are
authenticated by the end-to-end session. Broadcast (public) mesh messages never
go through the relay.

The relay does not protect against traffic analysis. Users who need that
should not enable the relay. It has not been independently audited.

## Development

```sh
go vet ./...
go test -race ./...
```

The tests include an end-to-end run with real WebSocket clients: live and
mailbox delivery, ordering, redelivery of unacknowledged messages, rejected
signatures, clock skew and fingerprint mismatches, session replacement,
keep-alive timeouts and rate limits.

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).

## License

Copyright (C) 2024-2026 Neo Mambi, LLC.

mesh-relay is free software: you can redistribute it and/or modify it under the
terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version. See [LICENSE](LICENSE).

Maintainer: OrelvisL &lt;orelvis15@gmail.com&gt;.
