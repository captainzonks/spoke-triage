# Changelog

<!--
==============================================================================
CHANGELOG.md - Release history
==============================================================================
Description: Notable changes in each release, newest first
Author: Matt Barham
Created: 2026-09-27
Modified: 2027-01-02
Version: 0.6.1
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

## [0.6.1] - 2027-01-02

### Fixed

- Make the emailed report readable (#59)

## [Unreleased]

### Fixed

- The email lists each LOW and INFO finding as its own bullet instead of
  joining them into one paragraph.
- A grouped finding says how many log patterns it covers instead of listing
  internal template ids, and the model is told not to write those ids in
  finding text.

## [0.6.0] - 2027-01-01

### Added

- `TRIAGE_MODEL=claude-haiku-5-5` is supported, with both of its price tiers
  (over 100,000 prompt tokens costs more) so the monthly budget still counts
  it. The default stays `claude-haiku-4-5` (ADR-033).

### Fixed

- A refusal, a cut-off reply, a reply without the report, or a malformed,
  empty or placeholder report now records the call's cost, fails the run and
  mails the reason. Before, the cost of such a call was never recorded.
- A mail for a run that was not classified no longer lists each severity as
  `None`.
- `--dry-run` prints the request a real run would send.

## [0.5.1] - 2026-12-08

### Fixed

- deps: Move off the yanked serde 1.0.229 (#49)

### Security

- `serde_json` updated from 1.0.154 to 1.0.157 for RUSTSEC-2026-0649 and
  RUSTSEC-2026-0650 (#47).

## [0.5.0] - 2026-12-03

### Changed

- The health verdict is computed from finding severities (`critical` for any
  CRITICAL, `degraded` for any HIGH, otherwise `healthy`) and the event total
  from the stored counts; the model is no longer asked for either (ADR-032).
- The `errors` and `warnings` Loki queries return up to 5000 entries each, up
  from 2000 and 1000.

### Fixed

- Peer search failures that quote a search query and a username now collapse
  into one template with both values replaced. Exemplar lines are unchanged.
- Log levels are matched in any casing. Lines labelled `Error` or `Warning`
  were silently left out of every report.
- Tool-call markup the model sometimes wrote into the run summary is removed.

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
