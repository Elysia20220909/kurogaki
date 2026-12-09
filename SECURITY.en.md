# Security Policy

English · [日本語](SECURITY.ja.md)

This document explains how to report security vulnerabilities in the **Kurogaki Japanese edition (`kurogaki`) code itself**. Kurogaki is an offensive-security tool that performs penetration testing, but what this document covers is not the results of attacking something with the tool; it is **vulnerabilities that arise when you operate or deploy this software**.

For example:

- Authentication bypass, privilege escalation, SSRF, or injection in the web UI / API server (`server/`)
- Exposure or plaintext storage of stored credentials or API keys
- Flaws that let the agent skip the human-in-the-loop approval step and run tools outside its authorized scope
- Supply-chain or dependency vulnerabilities

## How to report

**Do not file security vulnerabilities as public issues.** Once public, they can be exploited before a patch is available. Please use one of the following private channels instead.

1. Report through the repository's **Security** tab → **"Report a vulnerability"** (private security advisory, GitHub Private Vulnerability Reporting). Only maintainers can see this channel.
2. If that feature is not enabled, do not write sensitive details. Open only a minimal issue stating that you would like a private security contact, and ask the maintainers to open a private channel.

Including the following in your report speeds up triage:

- The affected component and version (release tag or commit hash)
- Reproduction steps and impact (what it lets an attacker do)
- If possible, a proof of concept (PoC) and a suggested mitigation

## Handling process

- Once we receive a report, we reply to acknowledge it within a reasonable time and assess its validity and severity.
- When a fix is ready, we coordinate with the reporter on the public disclosure timing as a **coordinated disclosure**. We do not disclose details before a fix is available.
- With your consent, we credit your contribution when we disclose.

## Supported scope

This repository is the volunteer-maintained independent project **Kurogaki**, evolved from [Autumn-27/ARTEX](https://github.com/Autumn-27/ARTEX) and [jiwoochris/artex-ko](https://github.com/jiwoochris/artex-ko) (see [`NOTICE`](NOTICE)). Security fixes are provided against the **latest default branch**. We do not guarantee backports to earlier releases. If a vulnerability also affects the original upstream codebase independently of Kurogaki's changes, we recommend reporting it to [Autumn-27/ARTEX](https://github.com/Autumn-27/ARTEX) as well.

## Out of scope

The following are **not** covered by this security policy.

- A vulnerability in **an external system** that you discovered by attacking it with Kurogaki. That is something to report to the owner of that system.
- Problems caused by running the tool against someone else's system without authorization. Such use is outside the [usage scope](README.en.md#authorized-use-and-legal-notice). In Japan, where they apply, it can violate the Act on Prohibition of Unauthorized Computer Access, Penal Code Article 234-2, or the Act on the Protection of Personal Information. The law of the place where the system is located applies as well.
- The mere fact that Kurogaki runs an offensive tool "by design." This tool is built to perform penetration testing within an authorized scope.

If you witness **misuse** of this tool (use beyond the authorized scope), do not report it through GitHub. Use the lawful reporting channels appropriate to the conduct (the owner of the affected system or the relevant authorities).

## Update Policy and Supply-Chain Verification (RFC 0010)

- **Manual apply only:** Kurogaki does not automatically install new releases. Updates are downloaded and staged only when an administrator explicitly invokes one-click update (`POST /api/update/apply`).
- **Update-check network traffic:** Opening the admin UI queries `/api/update/check` against `api.github.com` (cached for 30 minutes on the server) to display whether a newer release exists.
- **Signatures, SBOMs, and provenance:** Release builds publish `SHA256SUMS` covering all 5 ZIP archives plus `sbom-go.json` and `sbom-web.cdx.json`, signed offline with both Ed25519 (`SHA256SUMS.sig`) and post-quantum ML-DSA-87 (`SHA256SUMS.pq.sig`). Unsigned or tampered releases are rejected fail-closed. Build provenance can be verified via `gh attestation verify <asset> --repo Elysia20220909/kurogaki` (see [RFC 0010](docs/rfcs/0010-supply-chain.md)).
