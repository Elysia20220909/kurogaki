# AegisLoop User Guide

[日本語](USER_GUIDE_JA.md) · English

This guide explains the main end-to-end operational workflows in Liminwall: vulnerability diagnostics (full build), defense verification, detection-rule improvement loops (AegisLoop), and log-based incident investigation (default defense-only build).

For architectural background and local setup steps, see [architecture-en.md](architecture-en.md), [local-development.md](local-development.md), and [deployment-en.md](deployment-en.md).

```text
Assessment -> Confirm Finding -> Verify Detection & Blocking -> Improve Rule -> Rerun & Compare
Log Preparation -> AI Incident Investigation -> Inspect Raw Evidence & Follow-ups
```

## 1. Initial Setup

1. Start Liminwall with PostgreSQL following [deployment-en.md](deployment-en.md) or [local-development.md](local-development.md).
2. On first boot, read the one-time setup token from the server log (`POST /api/auth/init` or the initial setup screen) and sign in (`username: Liminwall`).
3. Configure an LLM provider under **System -> LLM Profiles** (or via `POST /api/llm/profiles`) and verify connectivity with `POST /api/llm/test`.
4. Note that in the default **defense-only** build, **Defensive -> Incident Investigation** and **Closed-loop -> Log Rule Evaluation** are active, whereas attack-simulation task creation requires the full `-tags offensive` build.

## 2. Running an Assessment Task (Full Build Only)

1. Open **Tasks -> New Task**.
2. Enter the authorized target description and objective.
3. Add at least one enabled **`allow`** rule in `intercept_rules` (e.g., `action: "allow"`, `kind: "exact_domain"`, `pattern: "purple-lab-target"`). Tasks without an active allow rule are rejected.
4. Monitor task status, pause/resume controls, containment stages, and discovered items in **Findings**.

## 3. Verifying Detection and Blocking (AegisLoop)

1. From a finding's **Defense Verification** view, record the expected detection hypothesis and select the audit log source (`file` upload or configured `splunk` search).
2. Run a paired baseline vs. rerun execution cycle (`/api/closed-loop/live-cycles`).
3. Compare emitted SIEM/WAF alerts against candidate rules in shadow evaluation without automatically deploying unverified policies into production.

## 4. Incident Investigation Without Prior Vulnerabilities (Default Build)

1. Open **Defensive Cases** and define target scope, time window, and source kind (`file` or `splunk`).
2. Inspect normalized timeline events and immutable hashes.
3. Explicitly trigger an AI investigation when ready; only selected evidence and excerpts are sent to the configured LLM profile, and findings distinguish **observed**, **inferred**, and **insufficient evidence** statements.
