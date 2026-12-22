# tessera-server

The sync server for Tessera: accounts, end-to-end encrypted vault storage, a change log per vault and WebSocket push. It never sees note contents or file names.

Run it with `go run ./cmd/tessera-server`. It listens on `TESSERA_ADDR` (default `:8484`) and keeps its SQLite database and blobs in `TESSERA_DATA_DIR` (default `./data`). On first start it prints a one-time setup code that the first sign-up (the admin) must enter. Run the checks with `make check`.
