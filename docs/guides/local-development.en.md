# Local Docker Development

> [日本語](local-development.md) · **English**

Liminwall is an independent project extending upstream ARTEX (`artex-ko`, see [`NOTICE`](../../NOTICE)) with defense validation and agent-driven incident investigation and containment. The default deployment starts **only Liminwall and PostgreSQL**. It builds the current Japanese UI and Go backend directly from source without needing upstream ARTEX images, and does not install Juice Shop or Splunk.

## Quick start

After starting Docker Desktop or Docker Engine with Compose v2, run the following command from the repository root (no host Go or Node.js installation required):

```sh
./scripts/dev/local-start.sh
```

The first build downloads dependencies and Chromium, so it takes several minutes. Once started, visit <http://localhost:8787/setup/> to create your administrator password. You can configure LLM keys later in the UI; the setup page opens without any API key configured.

Ports `8787` and recording proxy `8788` bind only to `127.0.0.1` on the local machine. Other Docker Compose projects remain untouched.

## UI language

The UI language is chosen **at build time** and defaults to Japanese (`ja`). Retired values such as `zh`, `ko`, or unknown values also fall back to Japanese.

| Value | Language |
| --- | --- |
| `ja` (default) | Japanese ([README.en.md](../../README.en.md) · [User Guide](USER_GUIDE.en.md)) |

```sh
./scripts/dev/local-start.sh   # Japanese UI
```

`deploy/compose/local.yml` passes the same locale to both the frontend build argument (`NEXT_PUBLIC_LOCALE`) and backend environment (`LIMINWALL_LOCALE`). Changing the language triggers a UI rebuild. The message catalog lives at `web/messages/ja.json`; verify no unintended CJK regression with `python3 -I scripts/ci/check-web-cjk.py web/out`.

For Go unit tests, run `go test $(./scripts/ci/go-packages.sh)` so Go does not traverse `web/node_modules`. User-facing backend assertions match `locale.T` Japanese strings and verify localization via `locale/localetest` (`Assert` / `ChineseLeak`). When running PostgreSQL integration tests (`LIMINWALL_PG_DSN`), give each package a fresh database so parallel packages do not interfere.

## Operations commands

```sh
# Status
docker compose --env-file .env.local -f deploy/compose/local.yml ps

# Logs
docker compose --env-file .env.local -f deploy/compose/local.yml logs --tail=100 liminwall

# Stop (preserves data and DB volume)
docker compose --env-file .env.local -f deploy/compose/local.yml stop

# Rebuild and restart after source changes
./scripts/dev/local-start.sh

# Run isolated defense validation, containment, and archive integration tests
./scripts/dev/local-test.sh
```

## Data and runtime configuration

- `.env.local`: generated on first run with a random DB password. Optionally add `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` here if desired.
- `.local-runtime/jwt.key`: signs login JWTs and encrypts stored LLM API keys and Splunk credentials ([RFC 0006](../rfcs/0006-secrets-at-rest.md), Japanese). Keep it paired with your database; losing or replacing it requires re-entering stored credentials. Do not store unencrypted backups of `jwt.key` alongside DB dumps.
- `data/`: workspace artifacts and execution logs.
- `liminwall-local_pgdata`: Docker volume holding PostgreSQL state.
- `skills/`: mounted agent skills from the repository.

Secrets and runtime artifacts are excluded from Git and the Docker build context. Note that running `docker compose config` without `--quiet` may print credentials to stdout.

To avoid port collisions on the host:

```sh
LIMINWALL_LOCAL_PORT=18887 LIMINWALL_LOCAL_PROXY_PORT=18888 ./scripts/dev/local-start.sh
```

Connect via `http://localhost:18887` and reuse those port variables (or set them in `.env.local`) for subsequent runs. When running multiple checkouts concurrently, also override `LIMINWALL_PROJECT_NAME` and `LIMINWALL_LOCAL_IMAGE`.

## File-upload workflow (default defense validation)

The default way to supply telemetry on the vulnerability detail screen is **file upload**. Configure the source name and timestamp/UUID/action/event-ID field mappings, run **Liminwall diagnosis + defense validation**, then upload JSON/JSONL/CSV audit and alert logs to judge detection and blockage without requiring Splunk. Diagnosis still requires an LLM profile and an authorized target.

Unless full-window telemetry or explicit "no alerts" confirmation is supplied, Liminwall avoids false "missed" conclusions. Raw uploaded payloads remain stored locally, excluded from compact summaries, and included in full JSON exports (see [Defense validation guide](../lab/purple-validation.md), Japanese).

### Practice log generation with local Juice Shop (optional)

> **Scope note:** Juice Shop is an optional external practice target used for published walkthrough captures; standard deployments and fresh-checkout tests do not install or require it.

When a separate `liminwall-practice-juice-shop-1` container is running alongside `liminwall-local-liminwall-1`:

```sh
sh scripts/lab/practice-logs-start.sh
```

1. Wait at least 30 seconds after starting the collector, set defense plan `ftp-access-v1`, select **File upload**, keep default field mappings, and trigger **Liminwall diagnosis + defense validation**.
2. Wait 70 seconds after completion and export evidence:

```sh
python3 scripts/lab/practice-export-latest.py 3
```

3. Upload `audit.jsonl` and `alerts.jsonl` from `evidence-local/juice-shop-defense/` (gitignored), verify continuity (5s heartbeat), and confirm verdict computation.

## Optional existing Splunk connection

1. Under **Defense validation → Splunk connection**, configure the existing management API HTTPS URL plus search credentials or bearer token (Liminwall does not create Splunk users or indexes).
2. Map separate audit and alert sourcetypes inside a single index along with the `liminwall_verification_id` UUID field and action field.
3. Save, enable, and test connectivity (inside Docker, avoid `localhost` if Splunk runs on the host or another container).
4. Configure an LLM and trigger **Liminwall diagnosis + defense validation** on an authorized finding; Liminwall attaches the UUID only to the vulnerability reproduction request, not login or benign control probes.
5. Collect telemetry 60 seconds after the run completes (see [Defense validation guide](../lab/purple-validation.md)).

## Post-incident investigation from historical logs

Under **Incident investigation**, follow **1. Prepare log evidence → 2. AI investigation**. Save raw logs from file uploads or Splunk first (no verification UUID or LLM call needed at ingest time). Triggering **Start AI investigation** loops hypotheses, read-only queries, raw inspection, observations, and follow-up plans within configured budgets (see [Incident investigation guide](../security/cert-investigation.md), Japanese).

## Scope of automated integration tests

`./scripts/dev/local-test.sh` runs in an isolated `liminwall-purple-test` Compose project with a temporary PostgreSQL database and tears down containers on exit. It uses local mock HTTP/TLS responders rather than real corporate SIEMs or external paid LLM APIs. Passing tests verify serialization, boundary guards, scope isolation, and persistence; they do not guarantee live corporate detection accuracy.

## Upstream attribution baseline

- Initial upstream archive baseline: `artex-ko-main.zip` (`867ea55c2690cdbc4cff8230325613d97b398bf7`) / Git baseline `ee978f84f7a82ba87bbd04b33b766395559bf6cd` (`jiwoochris/artex-ko`).
- Preserves upstream ARTEX (`Autumn-27/artex`) and `jiwoochris/artex-ko` notices under GNU AGPL-3.0 (see [`NOTICE`](../../NOTICE) and [`LICENSE`](../../LICENSE)).
