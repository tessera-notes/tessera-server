# Changelog

## 0.1.0 (public beta)

The first public release of the Tessera sync server.

- End-to-end encrypted sync for Tessera: the server never sees note contents, file names or passwords.
- Accounts, shared vaults with members and roles, invite links, sign-up codes, an admin section, storage quotas.
- Version history and deleted-note recovery, kept for 30 and 90 days by default.
- Lost device protection and password reset with recovery words.
- Runs as a published Docker image (amd64 and arm64) with three recipes: your own domain with Caddy, Tailscale only, or behind a reverse proxy you already have.
- Optional nightly encrypted backups to another machine, with a monthly restore check, and backup and restore commands.
