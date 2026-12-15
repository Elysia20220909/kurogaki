# Upstream Sync and Preventing Translation Drift (Maintainer Guide)

[日本語](MAINTAINING.md) · English

This document lays out the procedure a **maintainer** follows to keep up with changes in the
upstream repository `Autumn-27/artex` (no longer publicly accessible on GitHub as of 2026-12) while maintaining the
localization that makes Japanese the default. Contribution scope, legal responsibility, and the localization policy live in
[CONTRIBUTING.en.md](CONTRIBUTING.en.md); user-facing guidance lives in [README.en.md](../../README.en.md).
This document therefore focuses solely on **how that policy is actually enforced**.

The core goal of the localization can be summed up in one sentence: **preserve the original's
judgment performance exactly, while making Japanese the default for user-facing output**. The Korean
catalog was removed; `LIMINWALL_LOCALE=ko` and `NEXT_PUBLIC_LOCALE=ko` fall back to Japanese. That
boundary is easy to blur every time upstream updates, so the procedures and checks below prevent
translation drift.

---

## 1. The localization structure at a glance

This repository is the independent **Liminwall** project, evolved from `Autumn-27/artex` (no longer publicly accessible on GitHub as of 2026-12) and `jiwoochris/artex-ko`. Because Liminwall begins from a clean initial commit, upstream `main`'s historical commits are not contained in this repository's Git history. The notes below define the boundary between preserved internal reasoning prompts and localized user-facing text, along with reference diffing practices.

The deliverables fall into three groups.

- **Assets kept in the original language** (section 2). Translating them breaks performance or the
  ability to diff against upstream.
- **Output-language enforcement fixed in code.** `langDirective()` in `agent/prompt.go` appends to
  the end of each role's system prompt the instruction "write user-facing output in Japanese."
- **User-facing strings that are translated into Japanese.** The UI lives in `web/messages/ja.json`;
  the server's user-facing response strings live in named constants in each Go file.

---

## 2. Assets preserved in the original language (do not translate)

The following assets keep their original language (Chinese or English) and are not translated. When
an upstream change touches these assets, **apply it as is, without translating**.

- **The agent's internal reasoning prompts (the "brain" body).** These are the behavioral-instruction
  bodies in `agent/promptcatalog.go` and the DB seed `agent_prompts`. The behavior was benchmarked
  against the original (Chinese), so translating it introduces drift in the agent's judgment.
- **Strings that serve both as display and as agent input.** Some text that appears on the activity
  timeline while also being fed back as planner/reporter input context (task-abort reasons,
  interception-block messages, traffic-evidence helpers, and so on) is kept in the original, because
  a single record serves two purposes. The case-by-case rationale, the "brain boundary records" in
  `work/DECISIONS-FOR-JIWOO.md`, is a maintainer's working record and is not part of this
  repository. Inside the repository, the code comments at each site (search for "頭脳境界" or
  "F16") and the inventory in `locale/testdata/agent_text.golden` described below are the pointers.
  **Errors** that reach both the UI and agents carry the original text and a Japanese display text
  separately through `locale.AgentError` / `locale.AgentErrorf`, and HTTP responses use
  `locale.Display(err)`. `Error()` (the side agents read) keeps the original text. The agent-facing
  originals handled in #14 (the remainder of #14) are inventoried in
  `locale/testdata/agent_text.golden`, and changing an inventoried original fails a test. Originals
  outside the inventory are not pinned by tests, so take care not to change them. Swapping the
  arguments of `AgentError` and writing kana in the first (agent-side) argument also fails a test.
  Text that reaches both sides as JSON content rather than as an error (the binary-body placeholder
  for evidence) keeps the original in the value returned to agents and is replaced with the display
  value just before it goes into the HTTP response (`displayEvidencePreview` in
  `server/finding_traffic.go`).
  Errors that never reach agents (deletion, staging, recovery and compaction in `traffic/`) are
  written in Japanese directly, without keeping the original. `traffic/agentreach_test.go` guards
  that agent tools do not call them, so when you add a caller, decide where its error ends up and
  update the list in that test accordingly.
- **UI strings and attribution.** UI strings are Japanese only and live in `web/messages/ja.json`. Upstream attribution is preserved in [`NOTICE`](../../NOTICE) and [`LICENSE`](../../LICENSE).
- **Command, payload, code, URL, identifier, and log originals.** These are the originals needed for
  analysis, so they are not translated. Go code comments are the lowest priority as well and stay in
  the original until the upstream diff is finished.

---

## 3. The upstream tracking base

The upstream remote must be configured as follows. If it is missing, add it.

```bash
git remote add upstream https://github.com/Autumn-27/artex
git remote -v   # check that upstream shows up
```

The upstream base commit that the localization has finished applying is:

- **Base = `d003372`** (upstream `main`, 2026-10-03, merge of PR #189 `fix/sse-same-origin`).

This value means "every upstream change up to this commit is already folded into this repository."
Each time you apply a new upstream change, update this base using the method in section 7.

---

## 4. The procedure for bringing in upstream changes

### 4.1 Fetch upstream and inspect the difference

```bash
git fetch upstream
git rev-list --count d003372..upstream/main        # number of unapplied upstream commits
git log --oneline d003372..upstream/main           # list of unapplied commits
```

`git fetch` only updates upstream's remote-tracking branch, so it leaves the working tree and `HEAD`
untouched. If the count of unapplied commits is 0, you are in sync with upstream and there is nothing
more to do.

### 4.2 Classify the changed files

See which files the unapplied commits touched, and split them into the preserved assets of section 2
and the translation targets.

```bash
git log --name-status --oneline d003372..upstream/main
```

The classification criteria are as follows.

- If `agent/promptcatalog.go` / the `agent_prompts` seed, or the display-and-input strings of
  section 2, changed → **apply as is, without translating**.
- If Go backend logic (`db/`, `llmrec/`, `server/`, and so on) changed → apply the logic as is, but
  check for **newly introduced user-facing strings** (`writeErr`, and the like) and translate those
  into Japanese via `locale.T`.
- If the UI (`web/src/**`) changed and introduced **new screen strings** → do not hard-code them;
  add them as keys to `web/messages/ja.json`.
- If **upstream indicators pinned by the detection rules** changed (the prober User-Agent in
  `enrich/enrich.go`, the self-update User-Agent in `selfupdate/`, the audit marker in
  `guard/guard.go`, the destructive-command deny list in `db/db.go`, the default listen and
  recording-proxy ports in `cmd/liminwall/main.go`) → bring the Sigma/Suricata rules and the ATT&CK layer
  in `detections/`, as well as the values in `detections/indicators/liminwall_indicators.csv`, in line
  with the new values. These indicators are not translation targets but the **basis of detection**,
  so when upstream changes a value, the rules silently go stale. The indicator-match test in 5.4
  catches that mismatch automatically.

### 4.3 Apply

Merge or cherry-pick feature by feature, then translate the new strings you separated out in 4.2 into
Japanese. During the merge it is easy for an
original string to leak into a user-facing slot, so always run the checks in section 5 right after
applying.

> **Example (unapplied commits as of 2026-10-05).** The `git fetch upstream` result shows upstream
> `main` ahead at `b55ceb1`, with 2 commits (`86729b6`, the model-fallback approval-token metering
> feature, plus the merge commit `b55ceb1`) unapplied relative to base `d003372`. These commits touch
> Go logic such as `db/llm_usage.go`, `llmrec/llmrec.go`, `server/intercept.go`, and `server/server.go`,
> and `web/src/app/(main)/system/intercept/page.tsx`, `web/src/lib/api.ts`, `web/src/lib/mock/handler.ts`,
> and `web/src/lib/types.ts`. The maintainer therefore applies the Go logic as is and only extracts and
> translates the new screen strings introduced on the intercept settings page into `ja.json`
> keys. (These two commits had not yet been applied at the time this document was written, so the base
> stays at `d003372`.)

---

## 5. Translation-symmetry and drift checks

After applying an upstream change or doing translation work, verify the following three things.

### 5.1 Leftover Hangul in ja messages

`ja.json` values must not contain Hangul. The UI is Japanese only, so there is no other catalog
to compare against.

```bash
python3 -I scripts/ci/check-i18n-parity.py
```

### 5.2 Confirm that brain assets keep their original language

The brain body keeps the original Chinese, so if the **count of Han-character lines drops to 0** in
the check below, that is a signal that the brain was accidentally translated and contaminated.

```bash
python3 -c "import re; han=re.compile(r'[㐀-鿿]'); t=open('agent/promptcatalog.go').read(); print('promptcatalog.go CJK lines =', sum(1 for l in t.splitlines() if han.search(l)))"
```

Baseline (2026-10-05): `promptcatalog.go CJK lines = 70`. If this number drops sharply, check whether
the brain body was translated.

### 5.3 Make sure no original language leaks into the build output

The default static export is Japanese. Hangul in the prerendered HTML means a missing Japanese translation.

```bash
cd web && npm ci && NEXT_EXPORT=1 npm run build   # generates out/
cd .. && python3 -I scripts/ci/check-web-cjk.py
```

### 5.4 Make sure the detection indicators still match the upstream source

The rules in `detections/` are based on the strings that upstream actually emits (prober User-Agent,
self-update User-Agent, audit marker, destructive-command deny list). When an upstream re-sync changes
these values, the translation checks all pass while only the shipped rules silently stop matching. The
test below verifies bidirectionally that each indicator is still present in both the upstream source
and the rules, so run it after a re-sync.

```bash
detections/tests/indicators/run.sh   # runs in isolation under Docker; RESULT: PASS means a match
```

On failure it prints which indicator is out of sync and in which direction (whether the upstream
source changed or the rule changed), so bring the rules and the layer in line with the new values per
the last classification criterion of 4.2. This test also runs automatically in the repository CI
([`.github/workflows/detections.yml`](../../.github/workflows/detections.yml)) on every push/PR that changes
the rule tree or the upstream source files above, catching re-sync drift at the merge gate.

If you add a new indicator and in doing so **pin a new upstream source file** (as when adding the port
indicator from `cmd/liminwall/main.go`, for example), you must also add that file to the `push` and
`pull_request` `paths` filters of the workflow above. If you miss it, a PR that changes only that
source will not trigger the indicator test, and the drift will silently pass the merge gate. The
indicator test checks this synchronization itself (its fifth check, "CI triggers this test when any
pinned source changes"): if any non-`detections/` source the test reads is not listed in both `paths`
blocks, the test fails, so source pinning and CI trigger conditions cannot be merged out of sync.

### 5.5 When bumping the detection-test tool pins

The detection tests run `sigma-cli`, the SigmaHQ validator plugin (`pySigma-validators-sigmahq`), and
the Suricata image at fixed versions (the defaults in each `run.sh`, overridable via environment
variables). Bumping these pins can introduce **tool-side drift** rather than upstream-source drift. In
particular, the SigmaHQ validator adds new convention checks with each release, so
`detections/tests/sigma_lint/run.sh` may surface new issues in red. When that happens, bring the rules
in line with the new convention, or — if the convention does not fit a standalone rule set — record
the reason and add it to the exclusion list in
[`detections/tests/sigma_lint/validators.yml`](../../detections/tests/sigma_lint/validators.yml). If a
backend plugin changes its support, the `sigma_backends` test gives the same signal.

---

## 6. Finishing with build and test verification

After applying and translating, verify the backend and frontend per the
[development environment procedure in CONTRIBUTING.en.md](CONTRIBUTING.en.md#development-environment).
If you do not have Go locally, you can run the same thing under Docker.

```bash
docker run --rm -v "$PWD":/src -w /src \
  -v liminwall-gomod:/go/pkg/mod -v liminwall-gocache:/root/.cache/go-build \
  golang:1.26 sh -c 'pkgs=$(./scripts/ci/go-packages.sh) && go build $pkgs && go vet $pkgs && go test -count=1 $pkgs'
```

When you translate a user-facing string, add a regression test (`*_localized_test.go`) that asserts
that string as well, so that if a later upstream change pulls Chinese back in, the test catches it.
Always do translation verification with a capable (frontier-class) model. Low-cost, small models can
revert their output to the original language, so you must not judge whether a translation applied from
their output alone.

---

## 7. Base-update record

Once you have applied an upstream change and finished verifying it, **update the base commit value in
section 3 of this document to the new upstream commit** and include that change in the same commit or
a following one. Doing so lets the next maintainer confirm "how far things have been applied" in this
one place.

Commit messages follow the [commit-message rules in CONTRIBUTING.en.md](CONTRIBUTING.en.md#commit-messages).
For example, an upstream-sync commit is written like this (the description is in Japanese, per this
repository's actual rule).

```
chore(upstream): 上流 d003372..b55ceb1 を取り込み (intercept のトークン計量) + 新しい UI 文字列を翻訳
```

---

## 8. Review and verification rules of thumb (common pitfalls)

Here are two pitfalls maintainers repeatedly fall into when checking upstream applies, translations,
and documentation improvements. Both are cases where "the checking method itself is wrong, so you
mistake something healthy for broken," so they are fixed here as rules of thumb to prevent unnecessary
reverts.

### 8.1 Check the repository's CI status by specifying the repository

When a local checkout tracks upstream ARTEX alongside `origin`, `git remote` has both `origin`
(Elysia20220909/liminwall) and `upstream` (Autumn-27/artex) registered (see section 3). In this state, if
you do not specify a repository in a `gh` command, `gh` **picks the upstream repository as the
default** and shows you run results from upstream, which does not have our workflows. You can then see
upstream CI green and **mistakenly think our CI passed**, or judge our workflows (`ci.yml`, `ci-go.yml`,
`ci-web.yml`, `detections.yml`, `runner-isolation.yml`) as "HTTP 404 ... not found" by mistake.

So when checking CI, always name the repository explicitly.

```bash
gh run list -R Elysia20220909/liminwall --workflow ci.yml --limit 5
gh run list -R Elysia20220909/liminwall --workflow ci-go.yml --limit 5
gh run list -R Elysia20220909/liminwall --workflow ci-web.yml --limit 5
gh run list -R Elysia20220909/liminwall --workflow detections.yml --limit 5
gh run list -R Elysia20220909/liminwall --workflow runner-isolation.yml --limit 5
```

`ci.yml` runs on every pull request and every push to `main`, with one job, `docs-and-scripts`: the documentation link check and
the tests of the tools under `scripts/` and `lab/` (#115). `ci-go.yml` (the `go` job) does not run when only documentation,
`lab/`, `detections/`, `skills/` or `web/` changed, and `ci-web.yml` (the `web` job) runs on pull requests only when `web/`
changed. `runner-isolation.yml` (which checks the RFC 0004 runner isolation in Docker) runs once on a pull request that changes
the related files, when a non-draft pull request is opened or a draft is marked ready for review; adding the `run-isolation`
label or starting it by hand runs it again. The files each workflow watches are under its `paths`. A pull request with no run
of these workflows has not failed. What each job runs is in
[CONTRIBUTING.en.md, "What CI runs"](CONTRIBUTING.en.md#what-ci-runs).

Once set, you can make `gh` default to our repository even when you omit `-R`. Note, however, that
this setting is a **local gh setting** and is not committed to the repository, so you must set it
again on a new machine or a new checkout.

```bash
gh repo set-default Elysia20220909/liminwall
gh repo set-default --view   # check that Elysia20220909/liminwall shows up
```

### 8.2 Check external links in documents with GET, like a browser

Section 7 of the defense guide ([`docs/security/defense-en.md`](../security/defense-en.md) ·
[`defense.md`](../security/defense.md)) links to Japanese official channels (ipa.go.jp, jpcert.or.jp,
jvn.jp, ppc.go.jp, and the statute, MIC, NPA, and FSA pages). When checking whether these links
are alive, using only `curl -I` (a HEAD request) or the default User-Agent can **mistake a healthy
link for a broken one**. Some public sites reject HEAD, reject the default `curl` User-Agent, or
redirect. This section does not claim that the current channels do any of those things.

So check links **with a browser User-Agent, with GET, following redirects**.

```bash
UA='Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36'
for u in \
  https://www.ipa.go.jp/security/ \
  https://www.jpcert.or.jp/ \
  https://jvn.jp/ \
  https://www.ppc.go.jp/
do
  curl -sS -L -A "$UA" -o /dev/null -w "$u -> %{http_code} %{url_effective}\n" "$u"
done
```

A final status code of 200 means the link is valid at that moment. If the status code comes back
400 or 403, first suspect that the link is not broken but that **your checking method was blocked
by the server's access policy**, and re-check by eliminating factors one at a time: HEAD, the
default UA, and not following redirects. This example does not record a dated result for these hosts.

This manual procedure is automated as-is by `scripts/ci/check-external-links.py`. It gathers the external
links outside code fences and inline code from every tracked `.md` (excluding reserved and placeholder
hosts), checks their status with a browser UA, GET, and redirect-following as above, and retries on
network errors, 5xx, and 429 to separate transient flakes from real outages. It sorts results into four
classes: OK (2xx/3xx) · RESTRICTED (401/403/405/429 — the host is alive, only the checking method is
blocked) · ALLOWED (a known upstream-inherited dead link we cannot fix, listed in
`scripts/ci/external-links-allowlist.txt`) · DOWN (404/410/5xx/connection error — likely broken).

- Preview the targets without the network: `python3 -I scripts/ci/check-external-links.py --list`
- Release/periodic check (exits non-zero on a newly broken link): `python3 -I scripts/ci/check-external-links.py --strict`

External-link liveness is flaky, so it is **not a merge gate**. Run `--strict` manually before releases and during periodic checks, and confirm that no DOWN outside the allowlist has newly appeared. Known unfixable dead external links (for example a vanished external reference) go on the allowlist with a reason and are excluded from the strict check.

---

## 9. The release pipeline

Pushing a signed version tag (`v*`) makes [`.github/workflows/release.yml`](../../.github/workflows/release.yml)
create a **draft** GitHub Release on
[Elysia20220909/liminwall](https://github.com/Elysia20220909/liminwall) containing the zips,
SBOMs (`sbom-go.json`, `sbom-web.cdx.json`), `SHA256SUMS`, and build provenance attestations
([RFC 0010](../rfcs/0010-supply-chain.md)).
Self-update (`selfupdate.Repo`) reads only this repository (`Elysia20220909/liminwall`), and only publishes
after a maintainer attaches offline Ed25519 + ML-DSA-87 signatures via `scripts/release/sign-release.sh`.

### 9.1 How to cut a release

Push a signed stable tag starting with `v` to trigger the workflow; its `release` job waits for owner approval on the `production` GitHub environment before building (registering maintainer OpenSSH keys in `.github/release-signers` or OpenPGP keys in `.github/release-signers.asc` enforces `git verify-tag` automatically, and the `protect-release-tags-create` ruleset limits `v*` tag creation to repository admins):

```bash
git tag -s v0.3.15 -m "release v0.3.15"
git push origin v0.3.15
```

### 9.2 What the pipeline does

The workflow is one job that runs [`scripts/release/build.sh --release`](../../scripts/release/build.sh). The script statically exports and
embeds the frontend, then cross-compiles these targets into zips:

- linux/amd64
- linux/arm64
- darwin/amd64
- darwin/arm64
- windows/amd64

Archive names are `liminwall-<version>-<os>-<arch>.zip`, with the leading `v` removed from the version
(tag `v1.2.3` produces `liminwall-1.2.3-linux-amd64.zip`). `selfupdate.AssetName` looks up that same name.
It then writes `dist/SHA256SUMS` in `sha256sum` form (64 hex digits, whitespace, filename) covering
every zip. The linux/amd64 binary gets an `liminwall -h` smoke test.

Finally it creates a **draft** GitHub Release on this repository and attaches every zip, `sbom-go.json`, `sbom-web.cdx.json`, and `SHA256SUMS`. The in-app updater calls
`GET /repos/Elysia20220909/liminwall/releases/latest`, so a prerelease or draft alone is reported
as "no official release yet". A zip missing from the checksum file is refused.

This workflow does not publish a Docker image. Self-update uses the Release assets above.

### 9.3 Do the build assumptions match the repository structure

The pipeline runs on the following assumptions in [`scripts/release/build.sh`](../../scripts/release/build.sh).

- **Frontend embed.** `scripts/release/build.sh --release` statically exports the frontend and syncs it to
  `internal/core/server/webui/dist`. `//go:embed all:webui/dist` in `internal/core/server/webui_embed.go` embeds that location.
  To reuse an export that already exists, call the same script with `LIMINWALL_SKIP_FRONTEND=1`.
- **Binary and package paths.** `scripts/release/build.sh --target <os>/<arch>` produces the `dist/liminwall-<os>-<arch>/liminwall`
  binary and a zip package under `dist/`. The zip contains the binary together with a start script
  (`start.sh` on Linux/macOS, `start.bat` on Windows), `skills/`, `config.example.json`, and
  `README.md`. The zip name is `liminwall-<version>-<os>-<arch>.zip`, and that filename is the key in
  `SHA256SUMS`.

### 9.4 Docker images are outside self-update

`docker-compose.yml` no longer names an image by default; it pulls only what `LIMINWALL_IMAGE` names (pinned by
digest). Upstream's `autumn27/artex` is published by a third party and is not pulled by default. Which namespace this fork
should publish images under is undecided, and the release workflow does not push an image. The in-app
updater does not use Docker Hub; it uses the GitHub Release assets above.

### 9.5 Verifying locally without a tag

To check only the pipeline assumptions without cutting a public release, reproduce the release build
locally. If you do not have Go locally, you can run the same thing under Docker.

```bash
# 1) Static frontend export (the same stage release.yml runs inside scripts/release/build.sh)
cd web && npm ci && npm run build:static && cd ..
# 2) Place it where the binary embeds it (release.yml lets scripts/release/build.sh do this sync)
rm -rf internal/core/server/webui/dist && mkdir -p internal/core/server/webui/dist && cp -a web/out/. internal/core/server/webui/dist/
# 3) Package one target the same way the release does
docker run --rm -v "$PWD":/app -w /app \
  -e LIMINWALL_SKIP_FRONTEND=1 -e LIMINWALL_SKIP_NPM_CI=1 \
  -e LIMINWALL_COMPRESS=0 -e LIMINWALL_PACKAGE=1 -e LIMINWALL_PACKAGE_DIR=dist \
  -e LIMINWALL_BUILD_VERSION=v0.0.0-local \
  golang:1.26 bash -c 'apt-get update && apt-get install -y zip && ./scripts/release/build.sh --target linux/amd64'
# 4) Confirm the outputs: dist/liminwall-linux-amd64/liminwall · dist/*.zip · dist/SHA256SUMS
```

`dist/liminwall-linux-amd64/liminwall` is a statically linked ELF, and given `-h` it prints usage and exits
with code 0. This is the behavior the release workflow's smoke test confirms. Build outputs
(`dist/`, `internal/core/server/webui/dist/`) are not committed to the repository (they are excluded by
`.gitignore`).
