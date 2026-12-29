# Tessera server

The sync server for [Tessera](https://github.com/tessera-notes/tessera), a local-first Markdown notes app that opens Obsidian vaults as they are.

Notes are encrypted on each device before they leave it. The server stores and passes on encrypted data only: it never sees note contents, file names or passwords. It handles accounts, shared vaults with members and roles, a change log per vault with live updates, version history, and backups.

Status: public beta (0.1.0).

## Run your own

[docs/self-hosting.md](docs/self-hosting.md) sets it up with Docker in a few minutes, with your own domain, only over Tailscale, or behind a reverse proxy you already have. The image is `ghcr.io/tessera-notes/tessera-server` (amd64 and arm64).

## Develop

You need Go (the version in `go.mod`).

- `go run ./cmd/tessera-server` starts it on `TESSERA_ADDR` (default `:8484`), with its SQLite database and files in `TESSERA_DATA_DIR` (default `./data`). The first start prints a one-time setup code for the first account, the admin.
- `make check` runs the linters and tests.
- `make docker-check` builds the image for amd64 and arm64 and starts a test deployment (needs Docker with buildx).

See [CONTRIBUTING.md](CONTRIBUTING.md) to propose a change, and [SECURITY.md](SECURITY.md) to report a vulnerability.

## Not affiliated with Obsidian

Tessera opens Obsidian vaults but is not affiliated with or endorsed by Obsidian.

## Licence

Copyright (C) 2026 retransmit

This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. It is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See [LICENSE](LICENSE) for the full text.
