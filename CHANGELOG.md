# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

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
