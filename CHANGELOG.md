# Changelog

## 2.19 · 2026-12-30

- Company catalog moved to `config/catalog.local.json`. The package ships an example catalog only.
- `UPDATE.cmd` migrates the 2.15–2.18 catalog and Defender names, and keeps settings, read marks, cases and accounts.
- New **Updates** button: checks GitHub Releases, shows the changelog and installs after confirmation with SHA-256 verification and a backup.
- `UPDATE.cmd --rollback` restores the previous program files and keeps current data.
- Own vendor feeds live in `config/advisories.local.json`. Earlier edits are moved there.
- An interrupted update is undone on the next run of `UPDATE.cmd`.
- Watchlist groups in filters come from the active catalog.
- Fixed the container build, which could not find `login.html`.
