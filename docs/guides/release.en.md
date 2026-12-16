# Source Distribution & Fresh-Checkout Verification

> [日本語](release.md) · **English**

The distribution unit of Liminwall is this repository's source code and documentation. Default execution builds from `deploy/docker/Dockerfile.local` and runs **Liminwall + PostgreSQL** via `deploy/compose/local.yml`, requiring no private upstream images, developer API keys, or existing databases. Practice targets such as Juice Shop used in walkthrough captures are not bundled with the product.

Walkthrough captures and recorded verification scope live under [User Guide](USER_GUIDE.en.md) and [latest release validation record](../evidence/release-guide-validation-2026-10-11.md).

## First-run order for new adopters

1. Clone this repository (or unpack the source archive).
2. Start Docker Desktop or Docker Engine + Compose v2.
3. Run from the repository root:

```sh
./scripts/dev/local-start.sh
```

Container builds compile both the frontend and Go backend internally, requiring no host Go or Node.js toolchain. First launch pulls base images, packages, and Chromium. The UI defaults to Japanese (`LIMINWALL_LOCALE=ja`).

Set your initial administrator password at [http://localhost:8787/setup/](http://localhost:8787/setup/). Configure LLM providers under **System → LLM settings** before running scans or AI investigations (or AI Studio calls). Initial file parsing and local setup require no API keys.

`local-start.sh` generates random DB credentials in `.env.local` and creates `.local-runtime/jwt.key` for JWT signing and at-rest secret encryption ([RFC 0006](../rfcs/0006-secrets-at-rest.md), Japanese). Existing key files are preserved; empty key files trigger explicit recovery rather than silent replacement. Never commit `.local-runtime/jwt.key` or `.env.local`.

Containers run as non-root (`LIMINWALL_UID` / `LIMINWALL_GID`) so `data/` and `jwt.key` remain owned by your user:

- Agent commands run unprivileged (raw-socket SYN scans `nmap -sS` and `apt-get install` are unavailable; use TCP connect `nmap -sT`, `ping`, or Playwright).
- Leftover root-owned files under `data/` cause startup to pause with ownership-fix instructions.
- In-container web one-click self-update is disabled (read-only `/app`); update by rebuilding images.

For custom ports and operational commands, see [Local Docker Development](local-development.en.md). Root `install.sh` and `docker-compose.yml` remain upstream compatibility paths, not the primary install flow.

## Optional AWS Windows exercise bridge

A fresh checkout's **Closed-loop → AWS Windows exercise** starts unconfigured. Source includes `lab/attack-range/` bridges and scheduled-task chain runners, but no remote Windows/Splunk infrastructure, credentials, or historical state. When `.local-runtime/attack-range/bridge/compose.env` is present, `local-start.sh` also loads `deploy/compose/range-bridge.yml` (see [AWS Windows loop guide](../lab/aws-windows-loop.md)).

## Verification tests

Run from the repository root:

```sh
./scripts/dev/local-test.sh
python3 -I scripts/ci/check-doc-links.py
```

`local-test.sh` runs against a temporary PostgreSQL database (`liminwall-purple-test`, configurable via `LIMINWALL_TEST_PROJECT_NAME`) and mock HTTP/TLS endpoints without touching real databases or paid external APIs. `check-doc-links.py` validates all local file links and heading anchors across tracked Markdown files.

## Inclusion vs. exclusion scope

| Included | Excluded |
|---|---|
| Application source, dependency lockfiles, test suites | `.env`, `.env.local`, active runtime config files |
| Source Dockerfiles, Compose files, launch/release scripts | JWT keys, API keys, auth tokens, TLS/signing private keys |
| READMEs, architecture/security/RFC/guide docs | `data/`, `.local-runtime/`, `evidence-local/`, DB dumps |
| Reviewed walkthrough captures | Raw uploaded telemetry, production vulnerability exports |
| Upstream copyright notices and AGPL-3.0 license | Developer scratch workspaces or unreviewed artifacts |

Before cutting any release commit or source archive, inspect `git status --short` and `git diff --cached --stat` to confirm no secrets, JWT keys, raw logs, or DB dumps appear in tracked history, and include any updated bridge files (`deploy/docker/Dockerfile.range-bridge`, `deploy/compose/range-bridge.yml`, `lab/attack-range/{bridge,runtime,chain_runtime}.py`, `requirements-bridge.txt`).

## Clean-checkout isolation test

Run a second isolated instance without copying `.env.local`, `.local-runtime/`, or `data/`:

```sh
LIMINWALL_PROJECT_NAME=liminwall-clean-check \
LIMINWALL_LOCAL_IMAGE=liminwall-clean-check:dev \
LIMINWALL_LOCAL_PORT=18887 \
LIMINWALL_LOCAL_PROXY_PORT=18888 \
./scripts/dev/local-start.sh
```

Verify [http://localhost:18887/setup/](http://localhost:18887/setup/) displays a clean initial setup flow with zero prior tasks, logs, or LLM profiles. Stop afterward without deleting data using the same env vars and `docker compose --env-file .env.local -f deploy/compose/local.yml stop`.

## Binary releases & cryptographic dual signatures

Self-update binary releases follow a 3-stage pipeline:

1. Tag a commit already reachable from `main` with `vMAJOR.MINOR.PATCH` and push (`protect-release-tags-create` ruleset restricts `refs/tags/v*` creation to admins).
2. `.github/workflows/release.yml` pauses at GitHub Environment `production` (`wait_timer: 0`, `prevent_self_review` off for solo maintainer, admin bypass disabled, ref policy restricted to `v*`, zero environment secrets/variables). Verify tag/commit/`environment: production`/`release.yml` before clicking **Approve and deploy**. It builds 5 platform ZIPs, 2 SBOMs (`sbom-go.json`, `sbom-web.cdx.json`), `SHA256SUMS`, and SLSA build provenance attestations into a **draft** release.
3. Maintainer verifies provenance locally via `gh attestation verify` and runs `scripts/release/sign-release.sh vX.Y.Z` using the offline signing key (default `~/.config/liminwall-release/release.pem`, never committed or uploaded to GitHub Secrets) to generate **Ed25519 (`SHA256SUMS.sig`) + ML-DSA-87 (`SHA256SUMS.mldsa87.sig`) dual signatures** before publishing ([RFC 0010](../rfcs/0010-supply-chain.md), Japanese).

The runtime embeds two public verification keys in `selfupdate/signature.go` (primary + offline backup). Note that in-place auto-update swaps (`liminwall.new` / `liminwall.old`) only run on public releases (unauthenticated GitHub checks fail closed on private repos) and require write permission to the binary directory, so container runs keep `/app` non-writable under the unprivileged app user.
