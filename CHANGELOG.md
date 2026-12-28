# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1](https://github.com/steveyackey/sleuth/compare/v0.2.0...v0.2.1) (2026-12-28)


### Bug Fixes

* run on CPUs without AVX2 or Armv8.2 again ([#13](https://github.com/steveyackey/sleuth/issues/13)) ([cf6e6c7](https://github.com/steveyackey/sleuth/commit/cf6e6c78eeca889ead2c88fb2077720f37b9e203))

## [0.2.0](https://github.com/steveyackey/sleuth/compare/v0.1.2...v0.2.0) (2026-12-27)


### ⚠ BREAKING CHANGES

* macOS binaries need macOS 15 or later, and `cargo install` no longer works. Use Nix or a release binary; on macOS 11 to 14, stay on v0.1.2.

### Features

* rewrite sleuth in Blood ([#11](https://github.com/steveyackey/sleuth/issues/11)) ([8d42b2a](https://github.com/steveyackey/sleuth/commit/8d42b2afe3d1f5cb962103744fdb2506752d5eca))

## [0.1.2](https://github.com/steveyackey/sleuth/compare/v0.1.1...v0.1.2) - 2026-12-21

### Fixed

- never suggest deleting Git data or Nix store paths, and keep --script inert ([#9](https://github.com/steveyackey/sleuth/pull/9))

## [0.1.1](https://github.com/steveyackey/sleuth/compare/v0.1.0...v0.1.1) - 2026-12-07

### Fixed

- *(scan)* a walk always finishes, even on gated containers and special files ([#7](https://github.com/steveyackey/sleuth/pull/7))

### Other

- only release on feat, fix, perf or breaking commits ([#4](https://github.com/steveyackey/sleuth/pull/4))
- release v0.1.0 ([#2](https://github.com/steveyackey/sleuth/pull/2))

## [0.1.0](https://github.com/steveyackey/sleuth/releases/tag/v0.1.0) - 2026-11-27

### Added

- add --bench to find the fastest thread count
- support Linux (Fedora, NixOS) and agent-friendly output

### Other

- add MIT license
- *(macos)* default to 4 worker threads
- default to at least 16 worker threads
- *(nix)* [**breaking**] drop x86_64-darwin from the flake
- pin Nix 2.35 on Intel macOS runners
- enforce conventional commits and release with release-plz
- *(nix)* add flake for x86_64/aarch64 Linux and macOS
- Initial commit: sleuth, a read-only disk-space detective for macOS
