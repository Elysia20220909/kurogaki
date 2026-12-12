# Changelog

[日本語](../../CHANGELOG.md) · English

This document tracks changes in **Kurogaki**, following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). For upstream lineage (`Autumn-27/artex`, `jiwoochris/artex-ko`) and modification notices under GNU AGPL-3.0 §5(a), see [`NOTICE`](../../NOTICE) and [`LICENSE`](../../LICENSE).

## [Unreleased]

## [0.1.1] - 2026-12-12

### Security

- **Updated Go and `golang.org/x/net` to pick up security fixes:** The release build toolchain moves from Go 1.26.11 to 1.26.12 (`toolchain` in `go.mod`), the Go image used for source container builds moves from 1.27.4 to 1.27.5 (`deploy/docker/Dockerfile.local`, pinned by digest), and `golang.org/x/net` moves from v0.63.0 to v0.65.0. Along with x/net, `golang.org/x/crypto` moves to v0.61.0, `golang.org/x/sys` to v0.51.0, and `golang.org/x/text` to v0.45.0. Names usable in DNS are handled as before. Names that go through IDNA mapping and contain a label longer than 256 characters or an empty `xn--` label are now treated as invalid, because the updated `golang.org/x/net/idna` returns an error for them. Tor destination checks still block such a name when it ends in .onion (new test).
  - GO-2026-7037 (CVE-2026-97048): excessive allocations in media type parsing, reachable through `Request.ParseMultipartForm`, `Request.FormFile`, and others; Kurogaki uses these to accept file uploads.
  - GO-2026-7039 (CVE-2026-97049): small field names can pin large Content-Disposition headers in memory in `mime/multipart`.
  - GO-2026-7049 (CVE-2026-97053): an HTTP/2 connection through an HTTPS proxy is pooled under the target authority in `net/http`.
  - GO-2026-7051 (CVE-2026-97044): excessive CPU consumption in IDNA processing. Besides `net/http` in the standard library, `golang.org/x/net/idna` is affected; Kurogaki uses x/net/idna to normalize host names (Tor destination checks, company scope, and asset matching).
  - GO-2026-7052 (CVE-2026-97047): excessive CPU usage when forwarding many trailers. Besides `ReverseProxy` in the standard library, `golang.org/x/net/http2` is affected; in Kurogaki, go-mitmproxy, which handles HTTPS interception, pulls in x/net/http2.
  - GO-2026-7038 (CVE-2026-97050): excessive memory consumption in `Unmarshal` and `Decoder.Decode` in `encoding/json`, and in `Marshal`, `Unmarshal`, and others in `encoding/json/v2`. Only Go 1.27.0 through 1.27.4 are affected, which applies to source container builds; release builds (the 1.26 line) are not affected.
- **Added a check that blocks going back below these fixes:** `scripts/tests/test_supply_chain.py` verifies that the `go.mod` toolchain and the Go images in the `FROM` lines of every Dockerfile in the repository are at or above the fixed versions, that the images are pinned by digest, that `actions/setup-go` in CI and release builds takes the Go version from `go.mod`, and that `go.mod` requires `golang.org/x/net` at v0.64.0 or later without a `replace`. A `FROM` that takes its image from a build argument is rejected, because its version cannot be checked.

## [0.1.0] - 2026-12-10

### Added & Hardened (v0.1.0 release)

- **Completed RFC 0006 secrets-at-rest & master-key rotation (PR #1):** Added authenticated encryption, DTO masking, destination-change guards, and fail-closed runtime handling for `llm_profiles.proxy` and custom HTTP `tools.exec` (`headers`/`proxy`); separated session JWT HMAC-SHA512 signing keys via HKDF-SHA3-512 with legacy verification fallback; and added atomic cross-store master-key rotation (`DB.RotateMasterKey` and offline CLI `kurogaki secrets rotate-key`).
- **Completed RFC 0011 KUROGAKI // CONTAINMENT OPS Phase 2 & Phase 3 (PR #2):** Added campaign Stages 4–5 (setsid orphan shield & multi-threat final lockdown), deterministic ChaCha8 Endless Defense with UTC daily seeds, 6 unlockable tactical modules (including real `closedloop.Evaluate` dry-run previews), 10 achievements, and optional default-OFF LLM Live Flavor Mode (`PublicView`-only prompt, 12s timeout, 400-token cap, strict control-tag sanitization, instant deterministic fallback).
- **RFC 0005 5d Phase 2, dual-format tag verification, and test hardening (PR #3):** Added Linux `SECCOMP_RET_USER_NOTIF` real-time `connect`/`listen` syscall observation with automatic `/proc` fallback, OpenPGP (`.github/release-signers.asc`) + OpenSSH release tag verification, stabilized proxy own-side test port/NIC binding, and aligned script paths and `SHA256SUMS.mldsa87.sig` references across docs and workflows.

### Initial independent Kurogaki release structure (2026-12-10)

- **Reorganized as an independent defense-first project, `Kurogaki — 黒柿（黒垣）`.** Unified the Go module (`github.com/Elysia20220909/kurogaki`), CLI binary (`cmd/kurogaki`), environment prefix (`KUROGAKI_*`), auth cookie (`kurogaki_token`), container images/labels/paths, detection rules and indicators (`detections/`), cryptographic headers (`KUROPQ01` / `KUROGAKI ML-DSA-87`), web UI branding, and original emblem assets under `Kurogaki`.
- **Role- and category-based repository layout:** Organized Go packages under `internal/{core,defense,containment,ai,security}/`, Compose/Docker/seccomp/nftables definitions under `deploy/{compose,docker,nftables,seccomp}/`, scripts under `scripts/{ci,dev,release,lab,ops,tests}/`, and documentation under `docs/{guides,security,lab,project,rfcs,examples,evidence}/`, while keeping standard repository root entrypoints (`README.md`, `docker-compose.yml`, `Dockerfile`, `go.mod`).
- **Dedicated Kurogaki release signing keys & cryptographic domain separation:** Pinned dedicated offline Ed25519 + NIST FIPS 204 ML-DSA-87 primary and backup public keys for Kurogaki in `internal/security/selfupdate/signature.go` with regression tests enforcing separation from legacy ARTEX keys. Meanwhile, `secretbox` (`kurogaki/secretbox/v1/`, `kurogaki/secretbox/v2/`) and `pqarchive` (`KUROPQ01`, `kurogaki/pqarchive/v1`, `KUROGAKI PQ ARCHIVE ...`) intentionally use Kurogaki-specific domains; encrypted database columns, archives, and archive keys created by legacy ARTEX installations fail closed and are out of scope for in-place migration (start Kurogaki on a fresh database).
- **AGPL-3.0 attribution:** Added a root [`NOTICE`](../../NOTICE) file documenting upstream origins, modification date, GNU AGPL-3.0 ([`LICENSE`](../../LICENSE)), Apache-2.0 ([`internal/ai/webfetch/LICENSE-APACHE-2.0`](../../internal/ai/webfetch/LICENSE-APACHE-2.0), [`internal/ai/filetools/LICENSE-APACHE-2.0`](../../internal/ai/filetools/LICENSE-APACHE-2.0)), and MIT ([`web/LICENSE`](../../web/LICENSE)).

### Security & defense baseline (RFC 0001–0011)

- **Defense-first architecture and default defense-only build (RFC 0001 / 0003):** `./scripts/dev/local-start.sh` builds a defense-only binary by default; attack-simulation APIs return `404` and cannot be enabled at runtime. Incident investigation (Defensive) and offline detection-rule evaluation (Closed-loop / AegisLoop) are available by default.
- **Target scoping and ownership verification (RFC 0002):** Full builds (`KUROGAKI_OFFENSIVE=1`) enforce ownership verification and allow-rules at the recording proxy and connect gate, with a non-removable Tor/`.onion` deny floor.
- **Command runner isolation, per-task containers, and dedicated browser-runner auth (RFC 0004):** Agent commands execute in a dedicated `read_only: true` + `tmpfs` runner container whose sole network egress is the recording proxy. Supports optional container runtimes (`KUROGAKI_RUNNER_RUNTIME`), per-task runner containers (`KUROGAKI_TASK_CONTAINERS=1`), and dedicated-token `browser-runner` isolation (`KUROGAKI_BROWSER_RUNNER=1`). File tools use `os.Root` to prevent symlink escapes, and subreaper + `SIGSTOP` terminates descendants that escape their process group.
- **Task quarantine and staged containment (RFC 0005):** Automatically quarantines tasks attempting forbidden actions and cools down / quarantines tasks with repeated denials.
- **Secrets encryption at rest and Argon2id auth (RFC 0006 / 0007):** Encrypts stored API keys, notification channels, egress proxy passwords, and MCP env/headers; hashes administrator passwords with Argon2id; rejects `0.0.0.0/0` and `::/0` in `KUROGAKI_TRUSTED_PROXIES` at startup.
- **Post-quantum cryptography (RFC 0008):** Streaming hybrid HPKE archive encryption (`MLKEM1024-P384` / `MLKEM768-X25519`, wire magic `KUROPQ01`) and hybrid Ed25519 + NIST FIPS 204 ML-DSA-87 release verification.
- **Kurogaki ICE — 5-level active containment (RFC 0009):** End-to-end active intrusion containment from canary/honeypot alerts through process termination, egress isolation, and full lockdown (`BLACK` / `ABSOLUTE ICE`).
- **Supply-chain hardening (RFC 0010):** All GitHub Actions pinned to 40-char commit SHAs, build caches disabled in release builds, Go/Web SBOM generation, build provenance attestation, and signed tag verification.
- **KUROGAKI // CONTAINMENT OPS (RFC 0011):** Built-in, fully isolated turn-based tactical defense simulation training mode.
- **Legal notices (Japan & US federal law) and white-hat policy:** Documented relevant Japanese statutes, US federal statutes (18 U.S.C. §§ 1030, 2511, 2701; *Van Buren v. United States*), and [`docs/security/whitehat-policy.md`](../security/whitehat-policy.md).
