<div align="center">

# Liminwall

**Defense-first security operations, closed-loop detection verification (AegisLoop), and 5-level active containment (ICE)**

[![license: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![CI](https://github.com/Elysia20220909/liminwall/actions/workflows/ci.yml/badge.svg)](https://github.com/Elysia20220909/liminwall/actions/workflows/ci.yml)
[![CI Go](https://github.com/Elysia20220909/liminwall/actions/workflows/ci-go.yml/badge.svg)](https://github.com/Elysia20220909/liminwall/actions/workflows/ci-go.yml)

English · [日本語](README.md)

</div>

**Liminwall** is an independent, defense-first open-source security operations platform built on Go, Next.js, and PostgreSQL. It brings together incident investigation, closed-loop detection-rule validation (AegisLoop), 5-level active intrusion containment (Liminwall ICE), and post-quantum cryptography (PQC) in a single self-hosted application.

- [User Guide (English)](docs/guides/USER_GUIDE.en.md) ([日本語](docs/guides/USER_GUIDE_JA.md)): main procedures for assessment, defense validation, and incident investigation.
- [RFC Summary Index (0001–0012)](docs/rfcs/README.en.md) ([日本語](docs/rfcs/README.md)): defense-first defaults, quarantine, containment, PQC, and supply-chain specifications.
- [Maintainers & Governance](docs/project/MAINTAINERS.en.md) ([日本語](MAINTAINERS.md)): primary maintainer ownership, release sign-off, and review standards.
- [Attribution & Modification Notice (`NOTICE`)](NOTICE): upstream lineage (`Autumn-27/artex`, `jiwoochris/artex-ko`) and GNU AGPL-3.0 attribution.

> **Before you use it:** the default build is defense-only: attack simulation is disabled (its API returns `404`, it does not appear in the UI, and it cannot be enabled by runtime environment variables or settings; [RFC 0003](docs/rfcs/0003-defense-only-build.md), Japanese). The attack simulation in the full build may be used **only against targets that you own or for which you have explicit written authorization.** Unauthorized use can be illegal. Read the [authorized use and legal notice](#authorized-use-and-legal-notice) and the [license and disclaimer](#license-and-disclaimer) first.

**Contents:** [What it does](#what-this-project-does) · [Screens](#the-web-ui-in-operation) · [First run](#first-run) · [Full build](#full-build-including-attack-simulation) · [Safety mechanisms](#safety-mechanisms) · [Configuration](#configuration) · [Defense and detection material](#defense-and-detection-material) · [Documents](#usage-guides-and-exercise-evidence) · [Architecture](#system-architecture) · [Development](#development) · [Origin & Attribution](#origin-and-attribution) · [Legal notice](#authorized-use-and-legal-notice) · [License](#license-and-disclaimer)

## What this project does

| Stage | Build | Action | Result |
|---|---|---|---|
| Incident investigation | Default (cases that start without a vulnerability) / Full (investigations that start from a vulnerability) | Prepare historical log evidence from files or Splunk, then explicitly start the AI investigation | Hypotheses, log searches, checks of the raw records, follow-up plans, observed / inferred / insufficient evidence, investigation history and raw-record export |
| Independent Defensive case | Default | Without a vulnerability, specify the target and time range and create a case from file/Splunk logs | Immutable log evidence and a timeline, plus the same read-only Planner/Worker investigation |
| Defense validation | Full | Retest a vulnerability and match that run against audit/alert results from files or Splunk | Detection and blocking status, missing evidence and the causes to check, before/after comparison |
| Real execution loop | Full | Real Liminwall retest of an existing vulnerability → collect file/Splunk evidence → save a candidate rule → actually rerun with a new verification ID | Existing-alert judgments per run, baseline vs. candidate rule compared on the same rerun logs, rule revisions, raw-data hashes, and history |
| Optional AWS Windows loop | Full | Run a PowerShell/scheduled-task chain and normal business activity → analyze multiple logs and real alerts → improve the rule → rerun a variant. The existing Atomic scenarios are also supported | Before/after detection and false positives on the common sample, the result for a different variant, per-stage evidence and raw-data export |
| Log rule evaluation | Default | Separate labeled tuning and evaluation logs and compare baseline and candidate rules offline | TP/FP/TN/FN, precision, recall, false-positive rate, missing fields, and evaluation history |
| Vulnerability assessment (attack simulation) | Full | The existing Liminwall agents assess authorized targets | Vulnerabilities and reproduction evidence |

**Japanese-edition note:** the Build column is the build in which the row runs. "Default" is `./scripts/dev/local-start.sh` with no arguments (defense-only); "Full" is the build started with `LIMINWALL_OFFENSIVE=1`.

> **The default build is defense-only ([RFC 0003](docs/rfcs/0003-defense-only-build.md), Japanese).** Of the rows above, only incident investigation (Defensive cases that start without a vulnerability) and log rule evaluation run by default. The rows that execute attacks (defense validation, the real execution loop, the AWS Windows loop, and vulnerability assessment) run only in the [full build](#full-build-including-attack-simulation). The attack-simulation descriptions below assume the full build.

One web app splits the work into **Overview → Defensive / Closed-loop / attack simulation (Offensive)**. In Closed-loop's default **Real execution loop** tab, the user starts the baseline attack and a new rerun and collects the evidence. The existing **Log rule evaluation** tab remains. The [AegisLoop guide (English)](docs/security/aegisloop.en.md) ([日本語](docs/security/aegisloop.md)) and [source analysis](docs/security/aegisloop-source-analysis.md) (Japanese) show how the pieces connect.

**Actual emitted alerts and candidate-rule shadow matches are separate results.** Shadow evaluation computes the rule conditions over the real audit logs; it does not mean a SIEM alert fired or a policy was deployed. Native alert results are compared across the two executions, and baseline and candidate rules are also tested against the same audit events from the new execution. The real loop does not derive precision, false-positive rate, MTTD, or MTTR from just two attacks. Collection errors, incomplete scope, missing fields, and stale source/evidence snapshots remain explicit limitations. Automatic application of production SIEM rules or blocking policies is not provided. The optional [AWS Windows connection](docs/lab/aws-windows-loop.md) separately provides a path that actually applies dedicated rules in its fixed practice Splunk, and it keeps the permissions of general search connections unchanged.

The candidate's native-alert attribution is shown separately and requires an alert collected directly from Splunk with an explicit rule ID plus a rule SHA-256 matching the saved candidate. Uploaded rule references alone are not independent attribution, and `not_attributed` does not mean a confirmed miss or deployment failure. The 60-second post-run wait is a minimum; scheduled alerts or ingestion may arrive later. Recollect the same execution, or export and upload fresh evidence for the same scope, when needed.

**You can start with file uploads, without Splunk.** Defense validation uses logs tied to the retest UUID and execution time. Incident investigation also handles historical logs without a UUID and examines them read-only within the assets, time range, and paths the user specifies.

Preparing the log evidence and the basic analysis need no LLM. Vulnerability assessment, retests, and the **AI investigation** need an LLM connection that you configure; when an AI investigation starts, the selected vulnerability evidence and log excerpts are sent to that provider. The agents never widen the investigation scope on their own or automatically deploy production detection rules or blocking policies.

## The web UI in operation

> **Note on screenshots:** the six captures below were taken from the current Liminwall Japanese UI in mock preview (`NEXT_PUBLIC_MOCK=1`, 1440 × 900) on 2026-12-10. They are mock captures, not results of a real assessment or investigation.

### Default build (defense-only)

The three defensive screens were captured on 2026-12-10. They show the initial state, with no saved cases or evaluation records.

**Overview:** one screen shows the entry points to Defensive and Closed-loop together with the number of saved records. The numbers on the cards are counts of cases and evaluation records, not detection-performance metrics.

![Overview: the first screen of the default build, with the entry points to Defensive and Closed-loop](screenshots/ja/overview.png)

**Defensive · investigations that start from logs:** a case can start from file or Splunk logs even without a vulnerability. The order is **prepare the log evidence → save the case → start the AI investigation → review the evidence and the run record**. Below is the form that prepares the logs.

![Defensive alert and incident investigation: the form that starts from preparing log evidence](screenshots/ja/defensive.png)

**Closed-loop · log rule evaluation:** labeled tuning and evaluation logs are kept apart, and the baseline and candidate rules are compared offline. Below is the form that prepares the logs.

![Closed-loop log rule evaluation: the form that prepares the tuning data and the independent evaluation data](screenshots/ja/closed-loop.png)

### Full build (attack simulation)

The three screens below show the current Japanese UI (captured on 2026-12-10). The data is the demo data of the mock preview (`NEXT_PUBLIC_MOCK=1`): every target uses the RFC 2606 reserved domain `example.com`, RFC 5737 documentation addresses (`203.0.113.0/24`, `198.51.100.20`), and private address ranges. All three screens appear only in the build that includes attack simulation.

<p align="center">
  <img src="screenshots/ja/dashboard.png" width="900" alt="Assessment status: the attack-simulation overview"><br>
  <sub><b>Assessment status</b> (診断の状況) — active tasks, confirmed findings, asset nodes, LLM token spend, and the activity feed on one screen.</sub>
</p>

<p align="center">
  <img src="screenshots/ja/findings.png" width="900" alt="Findings list"><br>
  <sub><b>Findings</b> — results aggregated by severity, status, asset, and owning task, exportable to CSV.</sub><br>
  <sub>Finding <b>titles</b> are model-generated, so English can creep in, pulled along by the target app and its technical terms (see [Model selection and output language](#model-selection-and-output-language)). The titles and descriptions in this image are mock demo data.</sub>
</p>

<p align="center">
  <img src="screenshots/ja/chat.png" width="900" alt="Human-in-the-loop chat"><br>
  <sub><b>Chat</b> — a human steps into the autonomous run to inject hints while the agent summarizes its progress in Japanese.</sub>
</p>

### The 2026-10-11 screens and the real exercise results

The screens below show the earlier Korean UI. The results of the real AWS exercise (the before/after detection comparison) are on these screens and in the linked evidence.

<details>
<summary>Show the screens captured from AegisLoop running on 2026-10-11 (Korean UI)</summary>

**These screens were captured directly from AegisLoop running on 2026-10-11.** One web app moves between Overview, Defensive, Closed-loop, and attack simulation (Offensive). The saved exercise records on the screens are not included in a fresh installation. The screens use the Korean UI and predate the defense-first layout (RFC 0001).

#### Overview

One screen shows the entry points to independent incident investigation, detection improvement, and attack simulation, together with the saved records. The numbers on the cards count tasks, cases, and evaluation records; they are not detection-performance metrics.

![AegisLoop overview: the current web screen that connects Offensive, Defensive, and Closed-loop](docs/evidence/images/aegisloop-overview-2026-10-11.jpg)

#### Defensive · investigations that start from logs

A case can start from file or Splunk logs even without a vulnerability. The order is **prepare the log evidence → save the case → start the AI investigation → review the evidence and the run record**. Below is the input screen for preparing the logs.

![Defensive alert and incident investigation: the current screen, which starts from preparing log evidence](docs/evidence/images/aegisloop-defensive-2026-10-11.jpg)

#### Closed-loop · a real detection improvement and a re-check against a variant

In a separate **AWS Windows/Splunk exercise**, a PowerShell → scheduled task → delayed execution chain was tested. The common attack was detected both before and after the improvement, **false positives from normal business activity went from 1 to 0**, and after the improvement a different variant attack was also detected. These numbers are judgment counts on a limited exercise sample; they do not represent accuracy or false-positive rates across a production environment.

![Real Closed-loop result on AWS: detection of the common attack kept, normal false positive removed, an independent variant detected](docs/evidence/images/aegisloop-closed-loop-2026-10-11.jpg)

[Detailed evidence of the runs, multiple logs, and rule application](docs/evidence/windows-task-chain-2026-10-11.md) · [All screens and the scope of the evidence](docs/evidence/README.md) (both in Japanese)

#### Attack simulation · vulnerability assessment (Offensive)

As attack simulation for checking defenses, the existing Liminwall tasks, assets, vulnerabilities, traffic, and model usage are retained. Below is an assessment history saved in a separate local exercise.

![Offensive assessment status: records of tasks, vulnerabilities, assets, and activity](docs/evidence/images/aegisloop-offensive-2026-10-11.jpg)

</details>

## First run

You need Docker Desktop or Docker Engine with Compose v2. The current source is built inside containers, so Go and Node.js do not have to be installed on the host. The first build needs an internet connection to download images and dependencies.

```sh
git clone https://github.com/Elysia20220909/liminwall.git liminwall
cd liminwall
./scripts/dev/local-start.sh
```

1. On the [local first-run setup page](http://localhost:8787/setup/), create **your own administrator password**. No shared login or default password is provided. The page asks for the setup token: when you started with `./scripts/dev/local-start.sh` it is `LIMINWALL_SETUP_TOKEN` in `.env.local`; otherwise it is the value printed in the server log.
2. To use vulnerability assessment or the AI investigation, configure your own connection under **System → LLM settings**. The repository contains no provider API keys.
3. Register targets that you own or are authorized to assess. The standard deployment starts only **Liminwall and PostgreSQL**; it does not install a practice target app or Splunk.

The script generates the database password and the login signing key locally. The app opens at [http://localhost:8787](http://localhost:8787), and by default the app and recording-proxy ports are published on `127.0.0.1` only. Changing ports that are already in use, and the operating commands, are covered in [Local Docker Development](docs/guides/local-development.en.md).

**The standard entry point for this extension is `./scripts/dev/local-start.sh`.** The legacy `docker-compose.yml` and `install.sh` at the repository root preserve the upstream installation path; they are not the standard commands for running the current extension.

The configuration that uses the upstream image, the manual build from source, the one-click update, and deployment behind a reverse proxy are described in [Deployment and other installation methods](docs/guides/deployment-en.md).

## Full build (including attack simulation)

> **Japanese-edition note:** this section is an addition that summarizes how the defense-only default build differs from the full build.

`./scripts/dev/local-start.sh` with no arguments, and the distributed artifacts, are defense-only. The attack-simulation APIs return `404` and do not appear in the UI. No runtime environment variable or setting enables them.

To use attack simulation against targets you own or are authorized to assess, build and start the full image:

```sh
LIMINWALL_OFFENSIVE=1 ./scripts/dev/local-start.sh
```

In this configuration, agent commands (Bash, interactive shells, stdio MCP servers, and script-type custom tools) run in a separate container (`runner`). The only way out of `runner` is the recording proxy. Traffic outside the allow rules cannot leave, even from tools that ignore proxy settings (such as `nmap`) ([RFC 0004](docs/rfcs/0004-command-runner.md), Japanese). Compared with before, the following changes:

- Traffic recording cannot be switched off, because the recording proxy is the only place that judges traffic against the allow rules.
- TCP other than HTTP and HTTPS (`nmap -sT`, `ssh`, `nc`, and so on) reaches only the targets the task's allow rules permit, when the command is prefixed with `proxychains`. Example: `proxychains nmap -sT -Pn -n <target>`. The content of this traffic is not recorded.
- `ping`, UDP, and SYN scans (`nmap -sS`) are not available. The browser MCP reaches the targets the allow rules permit only inside a task.
- Chat commands that do not belong to a task cannot communicate outward. To examine an outside target, create a task.
- The agents' file tools (Read, Write, and so on) can read and write only the work folders of tasks and chats. `skills` is read-only.
- Register MCP servers that connect to external services as http or sse, not stdio.

In the full build, a task that attempts a forbidden operation is quarantined, and a task that keeps hitting refused operations has its traffic cooled down and is then quarantined ([RFC 0005](docs/rfcs/0005-task-quarantine.md), Japanese). The counts and durations for entering cool-down and quarantine can be changed with the server environment variables `LIMINWALL_CONTAINMENT_WINDOW_MIN`, `LIMINWALL_CONTAINMENT_DENIALS`, `LIMINWALL_CONTAINMENT_COOLDOWN_MIN`, `LIMINWALL_CONTAINMENT_REPEAT_WINDOW_MIN`, `LIMINWALL_CONTAINMENT_REPEATS`, and `LIMINWALL_CONTAINMENT_DURING`. The defaults and allowed ranges are in RFC 0005's "5b の設定と運用" (5b settings and operation) section. The server refuses to start with a value outside the range, and the mechanism cannot be disabled with 0 or similar. The compose files used by `LIMINWALL_OFFENSIVE=1 ./scripts/dev/local-start.sh` (`deploy/compose/local.yml`, `deploy/compose/runner.yml`) do not pass these variables to the containers, so this configuration runs with the defaults. The LLM-judgment trial (RFC 0005's 5c) has no environment-variable settings.

A binary built from source with `-tags embedui,offensive` and run without this configuration does not execute agent commands (and does not start on anything other than Linux). To run commands in the same place as the server for development or testing, add `hostexec` to the build. In that case the egress is not restricted.

```sh
cd web && NEXT_PUBLIC_OFFENSIVE=1 npm run build:static && cd ..
go build -tags embedui,offensive,hostexec -o liminwall ./cmd/liminwall
```

To embed the frontend from `web/out` into the backend, follow `scripts/release/build.sh` and [Local Docker Development](docs/guides/local-development.en.md).

> **Japanese-edition note:** the full build accepts the following additions. Both are optional and are not used unless you ask for them ([RFC 0004](docs/rfcs/0004-command-runner.md), Japanese).

- **Choose the runner's container runtime:** set `LIMINWALL_RUNNER_RUNTIME` (for example `runsc`) together with `LIMINWALL_OFFENSIVE=1`, and the runner container starts under that runtime. If the runtime is not registered with Docker, or the runtime after start-up differs from the one you named, the runner is not left running. Set it as a shell environment variable (a value written in `.env.local` is not read). Operation under `runsc` and Kata has not been verified yet.
- **Give each task its own runner container:** start with `LIMINWALL_OFFENSIVE=1 LIMINWALL_TASK_CONTAINERS=1 ./scripts/dev/local-start.sh`, and a dedicated `launcher` creates a runner container per task. Only the `launcher` container holds the Docker socket; the server does not get it. The Docker socket carries the same power as the host administrator, so use this only where the separation between tasks is needed.

## Safety mechanisms

> **Japanese-edition note:** this section is an addition that lists the design documents (RFCs).

The design decisions, the alternatives that were not taken, and the remaining limits are summarized in the [RFC index (English)](docs/rfcs/README.en.md) ([日本語](docs/rfcs/README.md)) and recorded in detail in the individual RFCs (Japanese).

| RFC | Subject |
|---|---|
| [0001](docs/rfcs/0001-defense-first.md) | Reorganizing around defense |
| [0002](docs/rfcs/0002-abuse-resistance.md) | Confining attack simulation to authorized targets |
| [0003](docs/rfcs/0003-defense-only-build.md) | Making the default build defense-only |
| [0004](docs/rfcs/0004-command-runner.md) | Running commands in a separate container and narrowing the network exit |
| [0005](docs/rfcs/0005-task-quarantine.md) | Quarantining tasks that try to break the rules, narrowing their traffic in stages, and testing the agents' judgment |
| [0006](docs/rfcs/0006-secrets-at-rest.md) | Encrypting stored secrets |
| [0007](docs/rfcs/0007-password-hashing.md) | Hashing the administrator password with Argon2id |
| [0008](docs/rfcs/0008-post-quantum.md) | Post-quantum cryptography upgrade |
| [0009](docs/rfcs/0009-liminwall-ice.md) | Liminwall ICE — Active Intrusion Containment & Ejection |
| [0010](docs/rfcs/0010-supply-chain.md) | Supply-chain readiness (SBOM, provenance, signed tags, update policy) |
| [0011](docs/rfcs/0011-game-mode.md) | LIMINWALL // CONTAINMENT OPS — built-in isolated tactical defense simulation game mode |
| [0012](docs/rfcs/0012-windows-endpoint-sensor.md) | Adding the Windows host to observation (stage 1: canary files and the built-in audit log; proposed, not implemented) |

Related documents: [transport encryption](docs/security/transport-encryption.md) (Japanese) · [egress firewall (nftables)](docs/security/egress-firewall.md) (Japanese) · [white-hat policy](docs/security/whitehat-policy.md) (Japanese) · [security policy](docs/project/SECURITY.en.md)

## Configuration

**Database** (`config.json`, or override with the `LIMINWALL_PG_DSN` environment variable):

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "liminwall", "password": "yourpass",
    "dbname": "liminwall", "sslmode": "disable"
  }
}
```

**LLM:** `export ANTHROPIC_API_KEY=sk-...` (or `OPENAI_API_KEY`), or enter it on the UI's "LLM settings" page. Optional environment variables: `LIMINWALL_LLM_PROVIDER` / `LIMINWALL_LLM_MODEL` / `LIMINWALL_LLM_BASE_URL` / `LIMINWALL_LLM_PROXY`. To use a Korean-made or open model, point `LIMINWALL_LLM_BASE_URL` at an OpenAI-compatible endpoint.

**Concurrency:** the number of worker agents spawned per task is adjustable under "System settings" (default 3).

**Common flags:** `./start.sh -addr :8787 -proxy :8788` — `-addr` serves the frontend and API, `-proxy` is the traffic-recording proxy port.

**UI language:** `LIMINWALL_LOCALE` (default `ja`; the retired `zh` and `ko` also give Japanese). The frontend reads it at build time and the backend at startup. (**Japanese-edition note**)

The settings for running behind a reverse proxy (`LIMINWALL_ALLOWED_HOSTS`, `LIMINWALL_TRUSTED_PROXIES`, SSE buffering) are in [Deployment and other installation methods](docs/guides/deployment-en.md#reverse-proxy-deployment-https--expose-only-443).

### Model selection and output language

Localization of the output is **steered by a prompt directive (`langDirective()` in `internal/ai/agent/prompt.go`), not enforced by a hard-coded cap.** So how consistently the output stays in the instructed language depends on the model's capability, the role, and the context. If you need a different output language, adapt that directive.

- **Use a capable frontier model.** In a short validation run that applied only the production directive against a local isolated sandbox, the default model `claude-opus-4-8` kept user-facing output in the instructed language (Korean, in the Korean edition) across all four roles — planner, worker, reporter, and an authorized-sandbox planning request — with no refusals. `gpt-4o` also stayed in the instructed language on the same scenarios. A cheaper, smaller model (for example `gpt-4o-mini`), by contrast, let the report fall back to the original language (Chinese). Output-language quality tracks model capability directly, so use a capable model wherever a human reads the report.
- **Some role- and context-dependent drift remains.** Divergence shows up in role and output format more than in language itself. In particular, short outputs such as the worker's final one-sentence summary can expose the model's English chain-of-thought verbatim, and the structured fields of `report_finding` can lean toward English, pulled along by the target app and its technical terms. In an earlier run, `gpt-4o`'s planner situation summary also reverted to Chinese on some turns. Stating the output language explicitly in the task instruction raises the fidelity.
- **Give reasoning models a generous `max_tokens`.** A reasoning model that uses a separate thinking channel can spend a small response-token budget entirely on internal reasoning and leave the user-facing final answer empty. Here the answer itself disappears rather than the language, so set that LLM profile's `max_tokens` high enough.

> **Token-cap pitfall on the OpenAI-compatible path.** OpenAI-family models such as `gpt-4o` cap response tokens at 16,384. OpenAI-compatible requests, however, carry a larger default output cap (32,768), so leaving it unchanged makes every call fail with `400 (max_tokens is too large)`. In that case, **set that profile's `max_tokens` to 16,384 or lower on the LLM settings page.** Anthropic-family models (including the default `claude-opus-4-8`) allow 32,768 and do not hit this pitfall.

> **Japanese-edition note:** in this edition the output language described above is Japanese. Stating the output language in the task instruction raises the fidelity in the same way.

## UI language

> **Japanese-edition note:** this section is an addition that explains how the language is chosen.

`./scripts/dev/local-start.sh` with no arguments starts with the **Japanese UI**. The UI language is fixed **at build time**.

| Value | Language |
| --- | --- |
| `ja` (default) | Japanese |
| `zh`, `ko`, and unknown values | Fall back to Japanese (retired) |

```sh
# Docker (the standard path)
./scripts/dev/local-start.sh             # Japanese by default

# Development: frontend
cd web && npm run dev
```

- The Japanese strings are in `web/messages/ja.json`. The Chinese catalog `zh.json` and the Korean catalog `ko.json` have been removed.
- The backend's error messages, investigation-report boilerplate, and log notifications are also in Japanese. Whether `LIMINWALL_LOCALE` is unset, `ko`, or an unknown value, the backend runs in Japanese.
- The agents' internal reasoning prompts stay in the original language regardless of the UI language, to preserve their decision-making performance.

## Defense and detection material

This repository aims to help the **defending side** understand how autonomous AI attacks work and build the capability to detect and block them. It takes the Liminwall behavior described in [System architecture](#system-architecture) below and turns it around into a **defender's view**, laying out what to observe and where to tighten.

- **[Defense & Detection Guide (docs/security/defense-en.md)](docs/security/defense-en.md)** (also in [Japanese](docs/security/defense.md))
  - How autonomous AI attacks differ from traditional scanners, why they are hard to detect, and how to detect them anyway
  - The fingerprints a defender can observe (IoCs and behavioral signatures) — separated into the target view and the forensic view
  - The entry points attackers target and the corresponding hardening (auxiliary authentication and identity verification, API authorization, credential stuffing, session and secret management)
  - WAF/SIEM/authentication-log detection rules (pseudo-rules), a hardening checklist, and an incident-response summary
  - Japanese official channels for advisories (IPA, JPCERT/CC, JVN, and the Personal Information Protection Commission) and the leak-reporting duties under the Act on the Protection of Personal Information. The Telecommunications Business Act's accident report applies to telecommunications carriers
- **[Deployable detection rules (detections/)](detections/)** — the guide's fingerprint detections shipped as ready-to-use rules: the host/log/SIEM layer as [Sigma](https://sigmahq.io) rules (atomic + correlation; use `sigma convert` for Splunk, Elasticsearch, and others), and the network layer as [Suricata](https://suricata.io) rules targeting the enrich prober and norma SDK WebFetch User-Agents.
  - **[ATT&CK coverage layer (detections/attack/)](detections/attack/)**: a [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) layer (JSON) that maps the rules above to the techniques they tag, so you can see at a glance which attack behavior each rule catches. Every technique comes only from a rule's `attack.*` tags, with nothing added by guesswork.
  - **[Machine-readable indicator list (detections/indicators/)](detections/indicators/)**: the unique fingerprints Liminwall itself emits, gathered into a single CSV (`liminwall_indicators.csv`) and shipped as a ready-to-import MISP event (`liminwall_indicators.misp.json`) as well, so you can drop them straight into a SIEM lookup table or a threat-intelligence platform (MISP, or anything that ingests the MISP format) as indicators of compromise (IoCs). Every value is a string verified in the repository source, and each row carries its source file and detection rule.
  - **[Host triage script (detections/triage/)](detections/triage/)**: a read-only script, [`liminwall_host_triage.py`](detections/triage/liminwall_host_triage.py), for the responder standing at a single suspected host's shell with no SIEM or network sensor. It checks the same fingerprints the rules above do, plus — on the box itself — the three host/DB indicators the indicator CSV deliberately carries without a Sigma rule because they are not log- or network-observable (the server listen port, the recording-proxy endpoint, the PostgreSQL exploration schema). It runs on the standard library alone with nothing to install, and every finding is a triage lead carrying the same caveat as its indicator row, never an attribution on its own.
  - The rules, the layer, the indicators above, and the host-triage script's self-test are all re-run and verified by the repository tests ([detections/tests/](detections/tests/)): a detection rule you cannot run is only a claim.

> This material is continually expanded. Suggest additional detection rules or hardening items as issues, and when you send a rule directly, please follow the contract in [the "Contributing detection rules and detection tests" section of the contributing guide](docs/project/CONTRIBUTING.en.md#contributing-detection-rules-and-detection-tests) (ground every indicator in observable fact, state the limits, pass static validation, and include a reproducible test).

## Usage guides and exercise evidence

The following documents are in Japanese.

- [Documentation index](docs/README.md): the documents under `docs/`, listed by purpose.
- [User guide (English)](docs/guides/USER_GUIDE.en.md) ([日本語](docs/guides/USER_GUIDE_JA.md)): main assessment, defense validation, and incident investigation workflows.
- [AegisLoop usage guide (English)](docs/security/aegisloop.en.md) ([日本語](docs/security/aegisloop.md)): real attacks, log collection, candidate improvements, new reruns, the APIs, and the existing offline evaluation.
- [AegisLoop UI verification](docs/evidence/aegisloop-mvp.md): saving independent cases, evaluating synthetic rules, and the implementation limits.
- [Source analysis and development scope](docs/security/aegisloop-source-analysis.md): call relationships, reuse and extension points, and follow-up requirements.
- [Defense validation](docs/lab/purple-validation.md): retests, file/Splunk evidence, and what the judgments mean and where they stop.
- [Agent-driven incident investigation](docs/security/cert-investigation.md): **1. prepare the log evidence → 2. AI investigation**, follow-up searches, budget, citations, stopping, and history.
- [Local Docker development (English)](docs/guides/local-development.en.md) ([日本語](docs/guides/local-development.md)): first-run setup, log collection and export, and tests.
- [Optional WAF/Splunk exercise environment](docs/lab/purple-lab.md): comparing detection, blocking, and misses against a separate Juice Shop target.
- [Egress firewall (nftables)](docs/security/egress-firewall.md): an optional setup that restricts traffic leaving the containers to destinations allowed on the host side.
- [System architecture](docs/guides/architecture-en.md) (English): the overall layers, the dual graph, the engine and the intent lifecycle, and the information exchange between agents.
- [Deployment and other installation methods](docs/guides/deployment-en.md) (English): the configuration that uses the upstream image, the manual build from source, the one-click update, and deployment behind a reverse proxy.
- [Optional Attack Range installation](docs/lab/attack-range.md): installs the official management API and web UI into local Docker; distinct from building Windows/Linux cloud exercise servers.
- [AWS Windows loop connection](docs/lab/aws-windows-loop.md): an optional bridge that connects an existing exercise environment to this web app. It covers the scheduled-task chain, the contrast with normal business activity, the variant re-check, and the three earlier Atomic scenarios. It is separate from the official management UI on port 4321.
- [Evidence from real local screens](docs/evidence/README.md): screens for vulnerabilities, defense validation, investigation preparation, and investigation progress, and the scope that was checked.

The latest integrated UI and the AWS before/after comparison are shown in [The web UI in operation](#the-web-ui-in-operation) above. Below are earlier defense-validation and incident-investigation screens left from the course of extending the features. The full captures and the limits of the judgments are collected in the [evidence guide](docs/evidence/README.md).

<details>
<summary>Show the earlier defense-validation and incident-investigation screens</summary>

**Defense validation from files:** detection records were confirmed with two audit events and two alerts, but whether the attack was blocked cannot be judged because the evidence is insufficient.

![Detection and blocking judgment of a file-evidence-based defense validation](docs/evidence/images/02-defense-validation.png)

**Starting from log-evidence preparation:** specify the target, time range, and paths from files or Splunk, save, and then start the AI investigation.

![Log-evidence preparation screen of an incident investigation](docs/evidence/images/03-investigation-setup.png)

**A real AI run history:** a run the user stopped after the model had been called twice. There were zero log searches, and the hypotheses below are not the result of a completed analysis.

![An AI investigation stopped by the user, with the saved hypotheses](docs/evidence/images/04-investigation-trace.png)

</details>

The Juice Shop in the published evidence is a **separately launched practice target** used to check the features; it is not part of the product's installation. AWS is likewise a separate environment for a temporary demonstration and evidence, and building long-lived service infrastructure is not a goal of this project. No production database, raw logs, LLM keys, or JWT keys are distributed. The mock-Splunk tests verify the connection, scope restrictions, and evidence preservation. **They do not prove a real corporate Splunk connection or detection accuracy.** The published real AI-investigation histories ended in a user stop or at the run limit, so they are not presented as examples of a run completing or of a confirmed compromise.

## System architecture

Liminwall is an **autonomous penetration system driven by LLM multi-agents.** It uses a single Go backend (with the Next.js frontend embedded) over PostgreSQL, and the agent capabilities are provided by the [`norma`](https://github.com/Autumn-27/norma) SDK. At its core is a **dual-graph structure** and the two autonomy mechanisms around it: process-level information exchange between workers, and the planner's multi-round shared todolist.

The overall layers, the dual graph, the engine and the intent lifecycle, the information exchange between workers, and the planner's shared todolist are described, with diagrams, in [System architecture (docs/guides/architecture-en.md)](docs/guides/architecture-en.md).

## Running and testing

```sh
# Build and run the current source
./scripts/dev/local-start.sh

# Extension integration tests against a separate temporary PostgreSQL and mock model/Splunk services
./scripts/dev/local-test.sh

# Stop only the real app; local data is kept
docker compose --env-file .env.local -f deploy/compose/local.yml stop
```

The integration tests use a temporary database in the `liminwall-purple-test` project and clean up the test containers when they finish. They run without a real LLM key or a production Splunk account. `scripts/dev/local-start.sh` performs the static UI build and the Go build. [Source Distribution & Fresh-Checkout Verification](docs/guides/release.en.md) ([日本語](docs/guides/release.md)) collects the criteria for excluding confidential and production data and the commands to reproduce the check.

## Development

Local development and testing:

```bash
./scripts/dev/dev.sh    # backend (:8787) + traffic proxy (:8788) + frontend next dev (:5173) → http://localhost:5173
```

- Backend: `go run ./cmd/liminwall` (without `-tags embedui` the frontend is not embedded)
- Frontend: `cd web && npm run dev` (proxies `/api` to the backend, with hot reload)
- Tests: `go test $(./scripts/ci/go-packages.sh)` (lists the same packages as `./...` without walking `web/node_modules`)
- Mock preview (no backend): `cd web && NEXT_PUBLIC_MOCK=1 npm run dev` (the mock demo data is in Japanese and covers only the attack-simulation side; investigations, log connections, and the improvement cycle are shown empty)

The repository is organized by role and category (see [Documentation index](docs/README.md#リポジトリ構成役割種類別)): `cmd/liminwall/` (entrypoint), `internal/{core,defense,containment,ai,security}/` (Go packages), `web/` (Next.js UI), `deploy/{compose,docker,nftables,seccomp}/` (deployment & runtime definitions), `scripts/{ci,dev,release,lab,ops,tests}/` (scripts), `docs/{guides,security,lab,project,rfcs,examples,evidence}/` (documentation), and `detections/` (detection rules & verification suites).

### AI Studio API (Playground / Message Batches / Agent SDK)

Available in both Defense-Only and full builds behind `requireAuth` (never returning raw API keys or redirecting saved keys across endpoints):

- `POST /api/llm/playground` — single-turn tool-free model completion test against an encrypted saved profile or ephemeral credential
- `POST /api/llm/batches`, `GET /api/llm/batches`, `GET /api/llm/batches/{id}/poll` — Anthropic Message Batches JSONL preview (`dry_run`), submission from findings/logs/custom requests, and same-origin result polling
- `GET /api/llm/agent-sdk/bundle` — exportable Python / TypeScript SDK snippets and MCP JSON configuration parameterized solely via `$LIMINWALL_TOKEN` and `$ANTHROPIC_API_KEY`

See the [changelog (docs/project/CHANGELOG.en.md)](docs/project/CHANGELOG.en.md) for release history and the [local run guide (docs/guides/local-development.md)](docs/guides/local-development.md) (Japanese) for test and build details.

## Origin and Attribution

**Liminwall** is an independent defense-first continuation evolved from GNU AGPL-3.0 upstream projects, adding a defense-only default build (RFC 0003), closed-loop detection verification (AegisLoop), isolated command/browser/per-task runners (RFC 0004), staged task quarantine (RFC 0005), encryption at rest and Argon2id auth (RFC 0006–0007), post-quantum cryptography (RFC 0008), 5-level active intrusion containment (Liminwall ICE, RFC 0009), supply-chain hardening (RFC 0010), and an isolated tactical defense simulation mode (RFC 0011).

- **Attribution & Modification Notice (GNU AGPL-3.0 §5(a)):** see [`NOTICE`](NOTICE) and [`LICENSE`](LICENSE) at the repository root.
- **Upstream lineage:**
  - `Autumn-27/artex` (original upstream project, GNU AGPL-3.0; no longer publicly accessible on GitHub as of 2026-12)
  - [jiwoochris/artex-ko](https://github.com/jiwoochris/artex-ko) (initial defense/detection guide and localization foundation, GNU AGPL-3.0; redirects to `artex-global`)
- **Agent SDK & adapted tooling:**
  - [Autumn-27/norma](https://github.com/Autumn-27/norma) (Copyright 2026 Autumn-27, Apache License 2.0; external Go module dependency and basis for adapted `internal/ai/webfetch/` and `internal/ai/filetools/`)
- **Localization & reasoning boundary:** To preserve agent decision-making quality, internal reasoning prompts remain in their original benchmarked language while user-facing outputs (findings, summaries, reports, chat replies), UI, and backend messages are localized in Japanese. Commands, payloads, code, URLs, and raw logs are preserved verbatim for analysis.

## Authorized use and legal notice

> ## 🚨 Security & misuse warning — read this first
>
> **This repository is published for use only within authorized environments, and only to build defensive and detection capabilities.**
>
> Liminwall's full build includes autonomous assessment and attack-simulation capabilities whose misuse can cause serious harm. In October 2026, Korean news outlets reported that investigators found indications the original upstream project (ARTEX) had been used in personal-data breaches targeting Korean financial institutions. Liminwall is not published to assist attackers; its purpose is to help defenders understand autonomous AI attack mechanics and build detection, blocking, and containment capabilities.
>
> - **Unauthorized use can be illegal.** Do not run any scanning, probing, or exploitation against systems you do not own or for which you lack explicit written authorization. In Japan, rendering a computer available for restricted use by entering someone else's identification code, or by entering information or a command that evades an access-control function, can violate the **Act on Prohibition of Unauthorized Computer Access** (不正アクセス行為の禁止等に関する法律). Damaging a computer used in someone's business, or causing it to operate contrary to its intended purpose and thereby obstructing that business, can violate the **Penal Code**, Article 234-2 (電子計算機損壊等業務妨害). Handle personal information within the scope where the **Act on the Protection of Personal Information** (個人情報の保護に関する法律) applies.
> - **Do not target live services or other parties' assets.** Verify only in learning, research, and locally isolated environments you own (deliberately vulnerable targets such as OWASP Juice Shop or DVWA).
> - **Read it from a defender's point of view.** This repository also compiles defensive and detection material, such as detection signatures and hardening checklists, for autonomous AI attacks. → **[Defense & Detection Guide](docs/security/defense-en.md)** (also in [Japanese](docs/security/defense.md))
>
> If you do not agree to this warning and to the [license and disclaimer](#license-and-disclaimer) below, do not download or use this repository.

> 📘 The project's purpose, what counts as "white hat," permitted and prohibited uses, and responsible disclosure are set out in the [white-hat policy](docs/security/whitehat-policy.md) (Japanese). Read it before performing any active operation.

Liminwall may be used **only against targets you own or for which you have explicit written authorization.** Any scanning, probing, or exploitation beyond the authorized scope can be illegal. Below is a summary of the Japanese laws that correspond to the conduct this sentence describes. Do not read it as saying that every scan is immediately a crime. Check the laws of the place where the target is located separately as well.

- Using a telecommunications line to make a computer available for use that an access-control function restricts, by entering someone else's identification code or by entering information or a command that evades that function, is prohibited by the **Act on Prohibition of Unauthorized Computer Access** (不正アクセス行為の禁止等に関する法律, Act No. 128 of 1999). The Act does not, by its terms, treat port scanning in general, without access control involved, as a crime.
- Damaging a computer or electromagnetic record used in another person's business, or giving a computer false information or an unauthorized command so that it operates contrary to its intended purpose and obstructs that business, can constitute **Penal Code** Article 234-2 (obstruction of business by damaging a computer; 電子計算機損壊等業務妨害).
- A personal information handling business operator that handles personal information is subject to the **Act on the Protection of Personal Information** (個人情報の保護に関する法律). Where a penetration test may touch personal information, keep its acquisition, viewing, retention, and deletion within that authorization and that Act, even when authorized.
- Use this for **learning, research, and verification in locally isolated environments.** Before targeting any live external system, you must secure written authorization and an agreed scope and time window.

Full license terms, usage restrictions, and the disclaimer are in the [License and disclaimer](#license-and-disclaimer) section below. Using this tool constitutes your agreement to those terms.

### United States law

> **Japanese-edition note:** this subsection is an addition for cases where the target or the user is in the United States. It is not legal advice. What follows summarizes federal statutes (the text of the United States Code was checked on 2026-12-09). It is not a complete list of the laws that may apply, and conduct not listed here is not thereby lawful. The states have their own computer-crime and interception laws. Check state law, and the law of the place where the target is located, separately.

- **The Computer Fraud and Abuse Act** (18 U.S.C. § 1030) prohibits intentionally accessing a computer without authorization, or exceeding authorized access, and thereby obtaining information from a "protected computer" (§ 1030(a)(2)(C)). It also prohibits knowingly causing the transmission of a program, information, code, or command and, as a result, intentionally causing damage without authorization to a protected computer (§ 1030(a)(5)(A)); and intentionally accessing a protected computer without authorization and, as a result, recklessly causing damage (§ 1030(a)(5)(B)) or causing damage and loss (§ 1030(a)(5)(C); the text of (C) names no intent or recklessness as to the damage). Attempts and conspiracies are punished as well (§ 1030(b)).
  - A "protected computer" includes a computer used in or affecting interstate or foreign commerce or communication, including a computer outside the United States that is used in a manner that affects interstate or foreign commerce or communication of the United States (§ 1030(e)(2)(B)).
  - The statute does not define "without authorization." The Supreme Court has held that a person "exceeds authorized access" when they access a computer with authorization but then obtain information located in particular areas of the computer, such as files, folders, or databases, that are off-limits to them (Van Buren v. United States, decided June 3, 2021). The Court did not decide whether such a limit must be technological or may also come from contracts or policies.
  - A person who suffers damage or loss by reason of a violation may bring a civil action, but only where the conduct involves one of the factors listed in § 1030(c)(4)(A)(i)(I)–(V), and within two years of the act or of the discovery of the damage (§ 1030(g)).
- **Interception of communications** (18 U.S.C. § 2511): intentionally intercepting a wire, oral, or electronic communication is prohibited (§ 2511(1)(a)). There are exceptions where the person is a party to the communication or one of the parties has given prior consent (§ 2511(2)(c) for a person acting under color of law, (2)(d) for anyone else); the exception in (2)(d) does not apply to an interception made for the purpose of committing a criminal or tortious act. These exceptions say only that the interception is not unlawful "under this chapter" (chapter 119 of title 18). Use the recording proxy only for your own traffic with targets you are authorized to test.
- **Unlawful access to stored communications** (18 U.S.C. § 2701): intentionally accessing, without authorization, a facility through which an electronic communication service is provided, or intentionally exceeding an authorization to access it, and thereby obtaining, altering, or preventing authorized access to a wire or electronic communication while it is in electronic storage in that system, is prohibited (§ 2701(a)).

## License and disclaimer

### Open-source license

This project is distributed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**. The full terms are in the [LICENSE](LICENSE) file at the repository root. Only the English original has legal effect. An unofficial Japanese reference translation is in [docs/project/LICENSE.ja.md](docs/project/LICENSE.ja.md).

The code in `internal/ai/webfetch/` is copied, with changes, from part of [norma](https://github.com/Autumn-27/norma) (Copyright 2026 Autumn-27, Apache License 2.0). The full Apache License 2.0 text is in [internal/ai/webfetch/LICENSE-APACHE-2.0](internal/ai/webfetch/LICENSE-APACHE-2.0).

Anyone is free to use, modify, and distribute it, but **derivative works must also be released under AGPL-3.0.** In particular, if you modify this project and **provide it to users over a network (e.g., as an online service), you must make the corresponding complete source code available to those users.** Liminwall likewise keeps AGPL-3.0 and records upstream attribution in [`NOTICE`](NOTICE).

> ⚠️ **Important:** an open-source license itself does not restrict how the software may be used. The "Usage restrictions" and "Disclaimer" below are an additional covenant and a serious notice that the original author requires of users — please observe them.

### Usage restrictions

- Use this tool to **read and study the source code**, and to **verify its technical principles in a locally isolated environment.**
- Unless the target is one you own or for which you have **explicit written authorization**, do not scan, probe, exploit, or attack any website, online service, or connected system.
- Using it for illegal intrusion, data theft, denial of service (DoS), or any other destructive or criminal activity is strictly prohibited.
- You must comply with the laws on network security, data protection, and computer crime of the country or region where you and the target system are located. In Japan, where they apply, those include the Act on Prohibition of Unauthorized Computer Access, Penal Code Article 234-2, and the Act on the Protection of Personal Information.

### Disclaimer

This project is provided "AS IS" without any warranty, express or implied. The original author and contributors are not liable for any direct or indirect damage, data loss, system damage, or legal dispute arising from the use of this tool (regardless of whether it was used appropriately). **Downloading, installing, or using this project is deemed to constitute your having read, understood, and agreed to all of the above conditions.**

**All legal responsibility and consequences rest with the user.**

## Community documents

> **Japanese-edition note:** this section is an addition that collects links to the edition's community documents.

- [Code of Conduct](docs/project/CODE_OF_CONDUCT.en.md)
- [Contributing guide](docs/project/CONTRIBUTING.en.md)
- [Maintainers & Governance](docs/project/MAINTAINERS.en.md)
- [Security policy](docs/project/SECURITY.en.md)
- [AGPL-3.0 license (unofficial Japanese reference translation)](docs/project/LICENSE.ja.md): only the English original, [LICENSE](LICENSE), has legal effect.
