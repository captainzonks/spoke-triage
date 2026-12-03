# Changelog

<!--
==============================================================================
CHANGELOG.md - Release history
==============================================================================
Description: Notable changes in each release, newest first
Author: Matt Barham
Created: 2026-09-27
Modified: 2026-12-03
Version: 0.4.4
==============================================================================
Document Type: Changelog
Audience: Operator, Module Developer
Status: Active (living document)
==============================================================================
-->

All notable changes to this project are documented here. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html). What
counts as a breaking change for a Spoke module is defined in the Spoke hub's
ADR-029.

## [Unreleased]

### Security

- Runtime images are built from `alpine:3.24.4` instead of `alpine:latest` and
  apply pending package updates, picking up BusyBox and OpenSSL fixes.
- `url` updated for RUSTSEC-2026-0592, and the yanked `pin-project-lite`
  0.2.17 replaced.
- The unmaintained notice for `chrono` (RUSTSEC-2026-0543) is ignored in
  `deny.toml` until the crate is replaced.

## [0.4.4] - 2026-11-16

### Changed

- Maintenance only; no user-visible changes.

## [0.4.3] - 2026-10-20

### Fixed

- deps: Bump rustls to 0.23.46 for RUSTSEC-2026-0346..0349 (#34)

## [0.4.2] - 2026-10-10

### Fixed

- analyst: Resolve list and range template refs instead of dropping the finding (#29)

## [0.4.1] - 2026-10-02

### Fixed

- analyst: Have the model cite short template refs, not hashes (#23)

## [0.4.0] - 2026-09-27

### Fixed

- analyst: Claim the newest pending run, retire superseded ones (#3)
- analyst: Validate finding hashes, write atomically, select by window (#4)
- common: Normalize clock times and quoted paths with spaces (#5)
- deps: Bump sha2 0.10 -> 0.11 (#14)
- deps: Bump rand 0.8 -> 0.10 (#15)
- Keep secrets out of Config behind a redacting Secret type (ADR-026) (#17)
- analyst: Drop prompt caching (ADR-027) (#18)
- Put the collector behind its own egress guard (ADR-028) (#19)
