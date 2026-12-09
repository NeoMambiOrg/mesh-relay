# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed
- Rolling deployments no longer roll back: while the previous process still holds
  the mailbox lock, the relay waits for it and answers `/v1/health` (other paths
  return 503 with `Retry-After`) instead of exiting.

## [1.0.0] - 2026-12-09

### Added
- WebSocket relay at `/v1/relay` implementing protocol v1 of the Freedom Mesh
  relay (HELLO, REGISTER with Ed25519 challenge-response, SEND, DELIVER, ACK,
  PING/PONG, ERROR), compatible with `RelayClient` in freedom-mesh 0.1.0.
- Durable store-and-forward mailbox (bbolt) with a 7-day TTL, per-recipient
  caps and deduplication by `msg_id`.
- Rate limits per fingerprint and per client IP, temporary bans for unanswered
  handshakes, one session per fingerprint.
- `/v1/health`, `/v1/ready` and token-protected `/v1/metrics` (JSON).
- `mesh-relay-probe`, an end-to-end check of a running relay.
- Container image and binaries for Linux, macOS and Windows.

[1.0.0]: https://github.com/NeoMambiOrg/mesh-relay/releases/tag/v1.0.0
