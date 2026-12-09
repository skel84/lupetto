# Changelog

User-visible changes to the `lupetto` CLI, `lupetto-explorer`, and the combined container. Releases are git tags `vX.Y.Z`; the [release workflow](.github/workflows/release.yml) publishes the combined Explorer image for each tag.

## v0.5.2 (2026-12-09)

Raises the per-layer limits `status` and `inspect` apply when they read an image's installed APKs. See the [release notes](docs/release-notes/v0.5.2.md).

### Fixed

- `status` and `inspect` read layers of up to 1 GiB compressed and 4 GiB uncompressed (were 512 MiB and 2 GiB). A Rust toolchain image with clang and lld (one 610 MiB layer, about 2.2 GiB unpacked) was reported as `error` with `installed layer validation failed`, so its selector tag was never set and the track was never rebuilt. The whole-image limits (2 GiB compressed, 8 GiB uncompressed) are unchanged.

## v0.5.1 (2026-11-26)

Security update of the toolchain, Go dependencies, and container base. Behaviour, records, and the products-file format are unchanged from v0.5.0. See the [release notes](docs/release-notes/v0.5.1.md).

### Security

- Builds with Go 1.27.4, fixing the reachable standard-library vulnerabilities of Go 1.27.1 in `net/http`, `crypto/tls`, `crypto/x509`, `html/template`, `net/textproto`, and `os`.
- Updates `github.com/andybalholm/brotli` to v1.2.7 (GO-2026-6888, CVE-2026-111497), `github.com/klauspost/compress` to v1.20.2 (GO-2026-6865), `github.com/containerd/containerd/v2` to v2.4.2 (GO-2026-7007), and OpenTelemetry to v1.47.0 (GO-2026-6974).
- The combined container uses a current Wolfi base, so its Brotli libraries are no longer affected by CVE-2026-111497. apko 1.4.5, `docker-cli` 28.5.0, and Cosign v3.1.3 stay pinned.

### Added

- The release workflow attests govulncheck's OpenVEX report (`--type openvex`) on the image digest with the same keyless identity as the signature, recording which Go advisories the shipped (no-cgo, linux/amd64) code reaches. Best-effort and report-only: if the scan or the attestation fails, the release still publishes and the digest has no OpenVEX attestation.

## v0.5.0 (2026-11-19)

Adds additional packages and a numeric image user to products. See the [release notes](docs/release-notes/v0.5.0.md).

### Added

- **Additional packages per product.** A product's optional `packages` list (and the repeatable `--package` flag on `build` and `sbom`) installs further top-level APKs beside the selected one, for example `postgresql-18-contrib` beside `postgresql-18`. Each is pinned to its highest version in the same signed APKINDEX, checked in the apko lock and the image, recorded in `request.packages`, `selection.packages`, and the `lupetto.image.packages` annotation, and covered by the validated SPDX document. `status` reports a changed list as `config-changed` (`configChanges: ["packages"]`). ([decision](docs/decisions.md#additional-packages-and-image-user-2026-11-19))
- **Image user.** A product's optional `user` (and `--user` on `build` and `sbom`) sets the image `USER` to a numeric `uid` or `uid:gid` and adds a `nonroot` account with those IDs, so charts that set `runAsNonRoot` without `runAsUser` can run Lupetto images. Recorded in `request.user` and the `lupetto.image.user` annotation; `status` reports a change as `config-changed` (`configChanges: ["user"]`).
- Explorer passes a tracked product's `packages` and `user` to its builds.

## v0.4.2 (2026-11-09)

Fixes `lupetto status` missing security fixes in subpackages. See the [release notes](docs/release-notes/v0.4.2.md).

### Fixed

- **Security fixes in subpackages make a track `fixes-available`.** Wolfi's security feed lists fixes under the origin package (`expat`), while an image's installed database names the subpackage (`libexpat1`). `status` looked the feed up by installed name only, so a subpackage fix never triggered a rebuild. It now checks the feed under the installed name and the APK origin. The installed-package cache moves to version 2, so v0.4.1 entries are read again once.

## v0.4.1 (2026-10-23)

Fixes Explorer with a products file mounted from a Kubernetes ConfigMap. See the [release notes](docs/release-notes/v0.4.1.md).

### Fixed

- **`lupetto products list` follows symlinks.** A ConfigMap volume mounts each key as a symlink (`products.yaml -> ..data/products.yaml`), which v0.4.0 refused with "products file must be a regular file, not a directory or symlink"; with the documented read-only mount, Explorer showed no tracks. `list` now accepts a symlink to a regular file. `add` and `remove` still refuse symlinks, because they replace the file by rename. ([decision](docs/decisions.md#products-file-symlinks-and-load-failures-2026-10-23))
- **Explorer no longer hides a products file it cannot read.** The Vulnerabilities page showed "No tracks", every track page answered 404 "track is not in the products file", and scanning stopped without a message. Now the Vulnerabilities page shows the error, track pages answer 503 with it, and Explorer logs the failure to stderr when it starts or changes and again on recovery.

### Added

- `lupetto_products_load_success` (1 or 0) and `lupetto_products_load_timestamp_seconds` on `GET /metrics`, without labels, also with `--scan-interval 0`.

## v0.4.0 (2026-10-23)

Explorer compares each Lupetto image's vulnerabilities with the upstream image it replaces, and exports its state as Prometheus metrics. The `lupetto` CLI is unchanged apart from the products-file field. See the [release notes](docs/release-notes/v0.4.0.md) for upgrade guidance.

### Added

- **Upstream vulnerability comparison.** An optional `upstream` map per product in the products file names, per selector, the image a Lupetto image replaces. Explorer scans each track's newest published image and that upstream image with the embedded Grype v0.121.0 library, counts unique issues per severity (aliases merged), and shows the difference on a new Vulnerabilities page, a per-track page of removed, remaining, and new issues, and a link on Images. Failed scans keep the previous result marked stale and are never shown as zero. ([README](README.md#upstream-vulnerability-comparison), [decision](docs/decisions.md#upstream-vulnerability-comparison-2026-10-23))
- **`--scan-interval`** (default `24h`; `0` turns scanning off) and **`--scan-max-image-size`** (default `2GiB` of compressed layers) for `lupetto-explorer`, and a CSRF-protected "Rescan all".
- **`GET /metrics`** in Prometheus text format: track state, status time, per-severity vulnerability counts, scan time, success, staleness, and database build times, plus Go and process metrics. It is exempt from `--allowed-host` for GET and HEAD.

### Changed

- `lupetto-explorer` now downloads Grype's vulnerability database from `grype.anchore.io` (about 195 MB, about 3.3 GB unpacked; allow about 7 GB of cache) and pulls upstream images from their registries, unless started with `--scan-interval 0`.
- The `lupetto-explorer` binary grows from about 10 MB to about 87 MB (stripped). Peak memory during scans was 260–330 MiB in verification; set a limit of at least 512 MiB.

### Compatibility

- Products files without `upstream` keep working unchanged; builds and `status` ignore the field. A v0.3.1 CLI rejects products files that use it, so run the v0.4.0 CLI with the v0.4.0 Explorer.
- The status document and build records are unchanged.

## v0.3.1 (2026-10-23)

Fixes a v0.3.0 regression that rejected builds of some packages. See the [release notes](docs/release-notes/v0.3.1.md).

### Fixed

- **SPDX validation of packages without origin entries.** v0.3.0 failed builds such as `kubectl-1.33 1.33` with `SPDX missing installed APK entry kubectl-1.33@1.33.4-r3 (x86_64)`. Newer Wolfi package SBOMs add an `origin` purl, older ones do not, and the always-added base layout made validation demand one from every APK. Origin entries are now optional per package; every locked APK still needs exactly one `distro` entry, and extra, duplicate, or changed entries of either kind still fail. ([decision](docs/decisions.md#optional-spdx-origin-entries-2026-10-23))
- **Failure causes in publication builds.** When a publication build failed in a local stage (build, SPDX validation, Docker load or tagging, result recording), stderr said only `build stage failed (…): build failed`. It now prints the detailed cause, as builds without publication do. `failure.json` and the `--json` record keep the sanitized message; registry and Cosign errors stay sanitized everywhere.

## v0.3.0 (2026-10-23)

Vulnerability scanners can now identify every Lupetto image as Wolfi. See the [release notes](docs/release-notes/v0.3.0.md) for upgrade guidance.

### Added

- **Wolfi base layout in every image.** Every build adds Wolfi's `wolfi-baselayout`, which installs `/etc/os-release`. Without it, Trivy detected no OS in images of packages such as `metrics-server` and reported no vulnerabilities at all, and Grype matched only Go modules, not APKs against Wolfi's feed. apko's retained lock records the exact version and SPDX is validated against it. The build fails unless the package is installed and `/etc/os-release` has `ID=wolfi` and a `VERSION_ID`. ([README](README.md#os-identity-and-base-layout))
- **`configChanges` status field.** Tracks list how their newest image differs from what a build would now produce: `entrypoint`, `caBundle`, or `baseLayout`. The status table prints one line per such track, and Explorer shows the list under "Configuration changed".

### Changed

- `status` reports a track as `config-changed` when its newest image's installed APKs lack `wolfi-baselayout`, so images built from packages that did not depend on it are rebuilt once.
- Every image now also contains `ca-certificates-bundle`, a dependency of the base layout, along with its `/etc/passwd`, `/etc/group`, `/etc/nsswitch.conf`, and `/bin` → `usr/bin` style links: about 146 KB compressed. `caBundle` and `--ca-bundle` keep their meaning, annotation, and file check.

### Compatibility

- v0.2.0's promise that builds without options give apko v0.1.0's configuration byte for byte no longer holds; every configuration lists `wolfi-baselayout`. Annotations and record version 6 are unchanged.
- Status document version 2 is unchanged; `configChanges` is optional. Consumers should show unknown `configChanges` values as a change. The v0.2.0 Explorer shows the new `config-changed` tracks as "Configuration changed" without the reason, and the v0.1.0 Explorer as "Unable to compare".
- Images whose closure already contained `wolfi-baselayout` (for example `busybox`) stay `current`.

## v0.2.0 (2026-10-22)

Lupetto images can now replace upstream images whose Helm charts pass only `args`. See the [release notes](docs/release-notes/v0.2.0.md) for upgrade guidance.

### Added

- **Image entrypoint.** `entrypoint: [...]` per product in the products file, and a repeatable `--entrypoint <element>` on `build` and `sbom`, set the OCI image `ENTRYPOINT`. The build fails clearly unless the executable resolves to an executable regular file in the selected package's closure. It is recorded as the `lupetto.image.entrypoint` annotation and the record's `request.entrypoint`. No `CMD` is set. ([README](README.md#image-entrypoint))
- **CA certificate bundle.** `caBundle: true` per product and `--ca-bundle` on `build` and `sbom` add Wolfi's `ca-certificates-bundle` for packages whose closure lacks system TLS roots (for example `external-dns`). apko's retained lock records the exact bundle version, and SPDX is validated against it. The build checks that `/etc/ssl/certs/ca-certificates.crt` exists. It is recorded as the `lupetto.image.ca-bundle` annotation and the record's `request.caBundle`. ([README](README.md#ca-certificate-bundle))
- **`config-changed` status state.** `status` reports it when a track's newest image was built with a different entrypoint or CA-bundle setting than the product now lists. It ranks between `update-available` and `fixes-available`, and `status --exit-code` exits 3 for it. Tracks also echo their requested `entrypoint` and `caBundle`.
- **Explorer** passes a tracked product's entrypoint and CA bundle to builds, taken from the products file and never from the form. It refuses a build (503) when the products file cannot be read, shows "Configuration changed" with a Rebuild action, and lists the options on the build page.

### Fixed

- **Exact-name provider precedence.** `busybox` with selector `1` (or `--apk-version 1.38.0-r3`) failed as ambiguous because `busybox-full` and `busybox-static` provide `busybox` at the same version. When distinct APKs tie at the selected version, the single APK named exactly as requested now wins. Other ties still fail as ambiguous, and version ranking is unchanged. ([decision](docs/decisions.md#exact-name-provider-precedence-2026-10-22))

### Compatibility

- Without the new options, builds give apko the same configuration as v0.1.0, byte for byte. Annotations and records are unchanged too, so existing tracks keep their status and need no rebuild. Image digests were never reproducible across separate builds: each build has a new creation time and a new workspace path inside `/etc/apko.json`. ([evidence](docs/verification.md#image-entrypoint-v020))
- Record version 6 and the status document version 2 are unchanged. The new fields are optional, and `config-changed` is an additional state value. Consumers that switch on `state` should treat unknown values as needing attention. The v0.1.0 Explorer shows them as "Unable to compare".
- A `busybox`-style request that used to fail as ambiguous now selects the exact-name APK.

### Documentation

- Recorded keyless identity verification of the v0.1.0 release image.

## v0.1.0 (2026-10-20)

First tagged release: the standalone CLI (`discover`, `build`, `sbom`, `status`, `products`, `images`, `inspect`, `verify`, `doctor`), with registry publication, Cosign signing and SPDX attestation (key or keyless), explicit target architecture, `status --exit-code`, and the optional `lupetto-explorer` dashboard and combined container.
