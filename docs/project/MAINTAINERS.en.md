# Maintainers and Governance

[日本語](../../MAINTAINERS.md) · English

This document defines the maintenance structure, primary maintainer responsibilities, release sign-off workflow, and security verification practices for **Liminwall** (`github.com/Elysia20220909/liminwall`).

## Maintainers

| Role | GitHub Handle | Scope of Responsibility |
|---|---|---|
| Primary Maintainer / Owner | `@Elysia20220909` | Core architecture (RFC 0001–0011), Go backend, ICE containment, PQC signing, release approval |
| Core Security & CI Maintenance | `@Elysia20220909` | Dependency triage (Dependabot), CodeQL & supply-chain checks (`test_supply_chain.py`), auth/containment invariant tests |

## Maintenance Workflow

1. **Defense-first invariants:** The default build always remains defense-only (RFC 0003). Attack simulation endpoints stay disabled (`404`) unless explicitly built with `-tags offensive`.
2. **Pull requests and automated gates:**
   - All changes target `main` via Pull Requests gated by `ci.yml`, `ci-go.yml`, `ci-web.yml`, `detections.yml`, and `runner-isolation.yml`.
   - Releases and tags (`v*`) require owner approval in the GitHub `production` environment and verification against `.github/release-signers.asc` (OpenPGP) plus ML-DSA-87 dual signatures.
3. **Dependency hygiene and vulnerability handling:**
   - Dependabot PRs are reviewed alongside `scripts/tests/test_supply_chain.py` and Go toolchain checks.
   - Vulnerability disclosures follow [`SECURITY.en.md`](SECURITY.en.md).
4. **Companion desktop client:**
   - The native desktop console (`liminwall-app`, Rust + Tauri v2) tracks this repository's canonical Go DTO contracts (`internal/core/server/dto.go`).
