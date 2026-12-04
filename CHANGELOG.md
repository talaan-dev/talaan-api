# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.4.2] - 2026-12-04

### Added
- `x-talaan-compacted-before` on every successful page of `/api/v1/backup` and `/api/v1/events`, next to
  `x-talaan-head`: where compaction cut the history (0: never), so a replica refuses time travel below it as this
  server does. If the server can't read it, the page is answered with `503` instead (the replica retries), never
  with a missing or 0 boundary. Error responses carry neither header.

### Changed
- talaan-core 0.4.18 (was 0.4.4).

## [0.4.1] - 2026-12-01

### Changed
- talaan-core 0.4.4 from crates.io (was a git tag), like the server.
- `GET /api/v1/search` follows the server's search limits when they are on (talaan-core 0.4.4 `SearchLimits`; off by
  default in Talaan 0.5.x; not for the admin or `[limits] exempt`): it returns the entries found up to the limit,
  with `X-Talaan-Search-Limit: size` or `time` when the result was cut.

## [0.4.0] - 2026-11-30

### Changed
- Follow talaan-core 0.4.0 (subschema, computed operational attributes, nested groups, migrated password hashes).

## [0.3.0] - 2026-11-30

### Added
- `GET /api/v1/backup?wait=<s>` (up to 30 s) long-polls for new events, for streaming replicas.
- `POST /api/v1/bind-failures` `{"dn","ip"}` (admin): replicas and cluster followers report failed logins.
- `DirError::Unavailable` maps to 503.

### Changed
- Follow talaan-core 0.3.0; rust-version 1.90.

## [0.2.0] - 2026-11-29

### Changes
- Client address from the request extensions for lockout and rate limits; `429` with `Retry-After`, `503` from replicas.
- `X-Talaan-Head` on `/api/v1/backup` for replica lag.

## [0.1.1] - 2026-11-29

### Changed
- Follow talaan-core 0.1.1.

## [0.1.0] - 2026-11-29

### Added
- First release, split out of the Talaan workspace.
