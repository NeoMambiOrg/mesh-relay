# Contributing to mesh-relay

Thank you for helping! Bug reports, fixes, tests, documentation and protocol
reviews are all welcome.

## Before you start

- For anything bigger than a small fix, open an issue first so we can agree on
  the approach. The wire format is shared with deployed clients
  ([freedom-mesh](https://github.com/NeoMambiOrg/freedom-mesh)): changes must
  stay interoperable.
- **Security problems:** do not open a public issue — follow [SECURITY.md](SECURITY.md).
- This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development

- Go 1.26 or later.
- Run the checks before opening a pull request:

  ```sh
  go vet ./...
  go test -race ./...
  ```

- Code, comments and documentation are written in English. Every Go file
  starts with:

  ```go
  // SPDX-License-Identifier: GPL-3.0-or-later
  // Copyright (C) 2024-2026 Neo Mambi, LLC
  ```

- Never log payloads, fingerprints or client IP addresses.

## Developer Certificate of Origin

Contributions are accepted under the [Developer Certificate of Origin
1.1](https://developercertificate.org/). Sign off every commit:

```sh
git commit -s -m "Describe the change"
```

By signing off you certify that you wrote the change or otherwise have the
right to submit it under the project's licence (GPL-3.0-or-later).
