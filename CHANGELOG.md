# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

# [2.7.0](https://github.com/flatcar/vex-automation/compare/v2.6.0...v2.7.0) (2026-12-09)

### Features

* add Gentoo Bugzilla package reports ([#24](https://github.com/flatcar/vex-automation/issues/24)) ([9eb84b6](https://github.com/flatcar/vex-automation/commit/9eb84b68adf8a07e01dfbd1413f59f46a8ef0926))

# [2.6.0](https://github.com/flatcar/vex-automation/compare/v2.5.0...v2.6.0) (2026-12-08)

### Features

* compare SBOMs and single files in diff-packages ([#29](https://github.com/flatcar/vex-automation/issues/29)) ([85dbf99](https://github.com/flatcar/vex-automation/commit/85dbf9963379ef11d3b1ea3cacb6180ee38d11bc))

# [2.5.0](https://github.com/flatcar/vex-automation/compare/v2.4.0...v2.5.0) (2026-12-07)

### Features

* add markdown output to diff-packages ([#28](https://github.com/flatcar/vex-automation/issues/28)) ([56f8da9](https://github.com/flatcar/vex-automation/commit/56f8da952b4ac0358fa13546b06b991d41d0e386))

# [2.4.0](https://github.com/flatcar/vex-automation/compare/v2.3.0...v2.4.0) (2026-12-07)

### Features

* add setup action that installs flatcar-vex from a release ([#26](https://github.com/flatcar/vex-automation/issues/26)) ([4b5d773](https://github.com/flatcar/vex-automation/commit/4b5d7739442ab27a5b3e5b48185895bc24627bef))

# [2.3.0](https://github.com/flatcar/vex-automation/compare/v2.2.2...v2.3.0) (2026-12-07)

### Features

* add diff-packages command for package version changes ([#25](https://github.com/flatcar/vex-automation/issues/25)) ([47c91d9](https://github.com/flatcar/vex-automation/commit/47c91d9e587781ea2c147791a0df327f9ea42b51)), closes [flatcar/package-helpers#2](https://github.com/flatcar/package-helpers/issues/2)

## [2.2.2](https://github.com/flatcar/vex-automation/compare/v2.2.1...v2.2.2) (2026-12-01)

### Bug Fixes

* correct "unparsable" spelling in README ([#23](https://github.com/flatcar/vex-automation/issues/23)) ([326ed70](https://github.com/flatcar/vex-automation/commit/326ed70bb7b7e84b8022b7cf913e5f4554bb7244)), closes [#22](https://github.com/flatcar/vex-automation/issues/22)

## [2.2.1](https://github.com/flatcar/vex-automation/compare/v2.2.0...v2.2.1) (2026-12-01)

### Bug Fixes

* **ci:** release with semantic-release, without a Release PR ([#19](https://github.com/flatcar/vex-automation/issues/19)) ([6b1a9e5](https://github.com/flatcar/vex-automation/commit/6b1a9e5e8f5abb2f33b1f7f4b7137eaca1b5d8e8)), closes [#21](https://github.com/flatcar/vex-automation/issues/21) [flatcar/safe-settings-admin#34](https://github.com/flatcar/safe-settings-admin/issues/34)

## [2.2.0](https://github.com/flatcar/vex-automation/compare/v2.1.0...v2.2.0) (2026-11-26)


### Features

* publish Linux packages and report sync-glsa progress ([#16](https://github.com/flatcar/vex-automation/issues/16)) ([1a7dac4](https://github.com/flatcar/vex-automation/commit/1a7dac4cb5e4ae96d9d9a23d6293385ead1b70ea))

## [2.1.0](https://github.com/flatcar/vex-automation/compare/v2.0.0...v2.1.0) (2026-11-25)


### Features

* Add SBOM CVE diff generation ([#14](https://github.com/flatcar/vex-automation/issues/14)) ([f025007](https://github.com/flatcar/vex-automation/commit/f0250074ddf75d79ebb7077b92c27cdd82296be2))


### Bug Fixes

* **ci:** make releases publish goreleaser binaries ([#13](https://github.com/flatcar/vex-automation/issues/13)) ([9c914aa](https://github.com/flatcar/vex-automation/commit/9c914aa93c54e9151f491058bcc49a59cfca0e74))

## [2.0.0](https://github.com/flatcar/vex-automation/compare/flatcar-vex-v1.0.0...flatcar-vex-v2.0.0) (2026-11-24)


### ⚠ BREAKING CHANGES

* correct GLSA/OSV matching, VEX statuses and SBOM/GLSA parsing ([#11](https://github.com/flatcar/vex-automation/issues/11))

### Bug Fixes

* correct GLSA/OSV matching, VEX statuses and SBOM/GLSA parsing ([#11](https://github.com/flatcar/vex-automation/issues/11)) ([84fdb4d](https://github.com/flatcar/vex-automation/commit/84fdb4dd17179d21c82a7308d1ac33e9016b8963))

## 1.0.0 (2026-07-29)


### Features

* Add basic SBOM parsing from GLSA ([9abf485](https://github.com/flatcar/vex-automation/commit/9abf485abf311f2759cce4f08796612ab46d04d1))
* Add basic SBOM parsing from GLSA ([f599aa9](https://github.com/flatcar/vex-automation/commit/f599aa9005e8f4f3971778ce2143bca4e0b213da))
* Add go release setup ([#9](https://github.com/flatcar/vex-automation/issues/9)) ([e48cfd2](https://github.com/flatcar/vex-automation/commit/e48cfd2fdfe9c51b0788065299ed441859e6b8f0))
* Bootstrap the go project ([a047d47](https://github.com/flatcar/vex-automation/commit/a047d47ae97532aca44adc59614fb825306f6e53))
* Initialize the go cli project ([a3f2708](https://github.com/flatcar/vex-automation/commit/a3f270893371d00333f0161386d922eb7e493040))

## [Unreleased]

- `sync-glsa` subcommand: clones or fast-forward-updates a local mirror of
  the upstream Gentoo GLSA corpus (`anongit.gentoo.org/git/data/glsa.git`)
  via `git`, so `generate --glsa-dir` has a ready-made input directory
  without the user sourcing one by hand.
- `generate` subcommand: reads a Flatcar SPDX SBOM and a local Gentoo GLSA XML
  directory, matches every ebuild package against every advisory (Portage
  version-range semantics, arch-filtered), and emits an OpenVEX document via
  `github.com/openvex/go-vex`. See `docs/plan.md` §3–§6 for the full PoC design.
- Initial Go CLI scaffold (`flatcar-vex`), built on Cobra.
