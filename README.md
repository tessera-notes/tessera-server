# tessera-server

The sync server for Tessera: accounts, end-to-end encrypted vault storage, a change log per vault and WebSocket push. It never sees note contents or file names.

Run it with `go run ./cmd/tessera-server`. It listens on `TESSERA_ADDR` (default `:8484`) and keeps its SQLite database and blobs in `TESSERA_DATA_DIR` (default `./data`). On first start it prints a one-time setup code that the first sign-up (the admin) must enter. Run the checks with `make check`.

## Running it for yourself and friends

[docs/self-hosting.md](docs/self-hosting.md) sets the server up with Docker: with your own domain, over Tailscale, or behind a reverse proxy you already have.

## Licence

Copyright (C) 2026 retransmit

This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. It is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See [LICENSE](LICENSE) for the full text.
