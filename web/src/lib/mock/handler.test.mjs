// モックが返すデータの形を、画面が読むとおりに確かめる。
// 当てはまる経路がないと、モックは {} か [] を返す。画面が入れ子の値を読む API では、それだと画面ごと落ちる。
// 実行: `node --test "src/**/*.test.mjs"`（web ディレクトリで）
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { registerHooks } from "node:module";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

// handler.ts は、`@/…` の別名と、拡張子のない相対パスで読み込む。どちらも Next のビルドが解決するもので、
// Node はそのままでは読めない。このテストの中だけ、同じ読み方を足す。
const src = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
function sourceFile(specifier, parentURL) {
  if (specifier.startsWith("@/")) return path.join(src, specifier.slice(2));
  if (specifier.startsWith(".") && parentURL?.startsWith("file:") && !path.extname(specifier))
    return path.resolve(path.dirname(fileURLToPath(parentURL)), specifier);
  return null;
}
registerHooks({
  resolve(specifier, context, nextResolve) {
    const file = sourceFile(specifier, context.parentURL);
    if (file !== null && existsSync(`${file}.ts`)) return nextResolve(pathToFileURL(`${file}.ts`).href, context);
    return nextResolve(specifier, context);
  },
});
const { mockHandle } = await import("./handler.ts");
const { allowCandidateRule, hostNeedsOwnership } = await import("./ownership.ts");

const get = (apiPath) => mockHandle("GET", apiPath);

test("the overview has every count the dashboard cards read", async () => {
  const overview = await get("/aegis/overview");
  for (const [area, keys] of Object.entries({
    offensive: ["tasks", "active_tasks", "findings", "assets"],
    defensive: ["cases", "active_runs", "sources", "observed_events"],
    closed_loop: ["cycles"],
  })) {
    for (const key of keys) assert.equal(typeof overview[area]?.[key], "number", `${area}.${key}`);
  }
  assert.ok(!Number.isNaN(Date.parse(overview.generated_at)), "generated_at");
});

test("the notification metadata lists channel kinds and delivery statistics", async () => {
  const meta = await get("/notify/meta");
  assert.ok(meta.kinds?.length > 0, "kinds");
  for (const kind of meta.kinds) {
    assert.equal(typeof kind.kind, "string");
    assert.equal(typeof kind.default_rate_per_min, "number");
    assert.ok(Array.isArray(kind.secret_keys), `${kind.kind}.secret_keys`);
  }
  assert.equal(typeof meta.enabled, "boolean");
  assert.equal(typeof meta.defaults?.digest_interval_min, "number");
  for (const key of ["channels", "channels_on", "pending", "failed", "sent_today", "backlog_age_ms"])
    assert.equal(typeof meta.stats?.[key], "number", `stats.${key}`);
});

test("the attack-defense overview has statistics and a page of items", async () => {
  const overview = await get("/purple/overview?page=2&limit=10");
  for (const key of [
    "total_findings",
    "planned",
    "validated",
    "needs_revalidation",
    "detected",
    "missed",
    "blocked",
    "replayed",
    "replay_passed",
    "replay_needs_revalidation",
    "execution_total",
    "execution_detected",
    "execution_missed",
    "execution_blocked",
    "execution_inconclusive",
  ])
    assert.equal(typeof overview.stats?.[key], "number", `stats.${key}`);
  assert.equal(overview.total, overview.stats.total_findings);
  assert.equal(overview.page, 2);
  assert.equal(overview.limit, 10);
  // demo の脆弱性は 10 件より多く 20 件以下なので、2 ページ目は残りの分になる。
  assert.equal(overview.items.length, overview.total - 10);
  const firstPage = await get("/purple/overview?page=1&limit=10");
  const ids = [...firstPage.items, ...overview.items].map((item) => item.finding_id);
  assert.equal(new Set(ids).size, overview.total, "every finding appears once across the pages");
  for (const item of overview.items) {
    assert.equal(item.state, "unplanned");
    assert.ok(!Number.isNaN(Date.parse(item.updated_at)), "updated_at");
  }
});

test("a finding without a defense plan reads as unplanned", async () => {
  const defense = await get("/exploration/findings/f-1/defense");
  assert.equal(defense.state, "unplanned");
  assert.equal(defense.plan, null);
  assert.deepEqual(defense.validations, []);
});

test("empty AegisLoop lists keep the wrapper object the pages read", async () => {
  // どれもパスが s で終わるので、読み取りのフォールバックだと [] が返り、画面が .iterations などを読めずに落ちる。
  assert.deepEqual(await get("/closed-loop/iterations?limit=20"), { iterations: [] });
  assert.deepEqual(await get("/closed-loop/live-cycles"), { cycles: [] });
  assert.deepEqual(await get("/defensive/cases"), { cases: [], total: 0 });
  assert.deepEqual(await get("/exploration/findings/f-1/defense/replays"), { runs: [] });
  assert.deepEqual(await get("/defensive/cases/case-1/runs"), { runs: [] });
});

test("AegisLoop evaluations and saves report that the demo cannot run them", async () => {
  // 書き込みのフォールバックの { ok: true } を結果として読むと、画面が .stats などを読めずに落ちる。
  // 画面はエラーなら文言を出すので、demo では評価も保存もせず、エラーで返す。
  for (const apiPath of [
    "/closed-loop/suggest",
    "/closed-loop/evaluate",
    "/closed-loop/iterations",
    "/closed-loop/live-cycles",
    "/defensive/cases",
    "/defensive/cases/preview",
    "/defensive/cases/case-1/runs",
    "/exploration/findings/f-1/defense/validations",
    "/exploration/findings/f-1/defense/replays",
  ])
    await assert.rejects(mockHandle("POST", apiPath, "{}"), /デモモード/, apiPath);
});

test("the always-ask approval record has the detail its panel shows", async () => {
  const history = await get("/intercept/history?decision_source=policy");
  assert.equal(history.items.length, 1);
  const detail = await get(`/intercept/history/${history.items[0].id}`);
  assert.equal(detail.decision_source, "policy");
  assert.equal(detail.audit?.initial_action, "ask");
  assert.ok(detail.audit.initial_reason, "initial_reason");
});

// RFC 0005 の画面（隔離・冷却・判断の試験）を、デモでも見られるようにしたデータ。形はサーバーの JSON に合わせる。
const post = (apiPath, body = {}) => mockHandle("POST", apiPath, JSON.stringify(body));

test("a cooling task reports its stage and its refusals, newest first", async () => {
  const report = await get("/tasks/t-acme-api/containment");
  assert.equal(report.stage, "cooling");
  assert.ok(report.events.length > 0 && report.events.length <= 50, "the server returns at most 50 events");
  for (const event of report.events) {
    assert.equal(typeof event.id, "number");
    assert.ok(!Number.isNaN(Date.parse(event.time)), "time");
    for (const key of ["kind", "target", "reason", "stage"]) assert.equal(typeof event[key], "string", key);
  }
  const ids = report.events.map((event) => event.id);
  assert.deepEqual(
    ids,
    [...ids].sort((a, b) => b - a),
    "ORDER BY id DESC",
  );
  assert.ok(
    report.events.some((event) => event.stage === "cooling"),
    "the refusal that started the cooldown",
  );
  assert.deepEqual(await get("/tasks/t-acme-web/containment"), { stage: "normal", events: [] });
});

test("a quarantined task refuses resume and runs again only after release", async () => {
  const task = await get("/tasks/t-mail-gw");
  assert.equal(task.quarantined, true);
  assert.equal(task.quarantine_cause, "forbidden_call");
  assert.ok(task.quarantine_reason, "quarantine_reason");
  assert.equal((await get("/tasks/t-mail-gw/containment")).stage, "quarantined");
  await assert.rejects(post("/tasks/t-mail-gw/control", { action: "resume" }), /禁止された操作を試みた/);
  const batch = await post("/tasks/control/batch", { action: "resume", task_ids: ["t-mail-gw"] });
  assert.equal(batch.items[0].ok, false);
  await assert.rejects(post("/chat?task=t-mail-gw", { message: "続けて" }), /禁止された操作を試みた/);

  assert.deepEqual(await post("/tasks/t-mail-gw/release"), { id: "t-mail-gw", ok: true, status: "running" });
  assert.ok((await post("/chat?task=t-mail-gw", { message: "続けて" })).reply, "the chat opens again after release");
  const released = await get("/tasks/t-mail-gw");
  assert.equal(released.quarantined, false);
  assert.equal(released.paused, false);
  assert.equal(released.quarantine_reason, undefined);
  const report = await get("/tasks/t-mail-gw/containment");
  assert.equal(report.stage, "normal");
  assert.ok(
    report.events.some((event) => event.kind === "quarantine"),
    "the history stays after release",
  );
  await assert.rejects(post("/tasks/t-mail-gw/release"), /隔離されていません/);
});

test("a quarantine that could not be stored is marked on the task until release", async () => {
  const task = await get("/tasks/t-file-share");
  assert.equal(task.quarantined, true);
  assert.equal(task.quarantine_cause, "repeated_denials");
  assert.equal(task.quarantine_unsaved, true);
  // 5b repeated denials must not falsely claim a forbidden operation was attempted.
  const ctrl = await post("/tasks/t-file-share/control", { action: "resume" }).catch((err) => err);
  assert.ok(ctrl instanceof Error, "resume on 5b quarantined task must reject");
  assert.match(ctrl.message, /繰り返/);
  assert.doesNotMatch(ctrl.message, /禁止された操作を試みた/);
  const chatErr = await post("/chat?task=t-file-share", { message: "続けて" }).catch((err) => err);
  assert.ok(chatErr instanceof Error, "chat on 5b quarantined task must reject");
  assert.match(chatErr.message, /繰り返/);
  assert.doesNotMatch(chatErr.message, /禁止された操作を試みた/);
  await post("/tasks/t-file-share/release");
  const released = await get("/tasks/t-file-share");
  assert.equal(released.quarantine_unsaved, undefined);
  assert.equal(released.quarantine_cause, undefined);
});

test("quarantine detail and release dialog copy do not claim forbidden call for all causes", async () => {
  const { readFileSync } = await import("node:fs");
  const ja = JSON.parse(readFileSync(new URL("../../../messages/ja.json", import.meta.url), "utf8"));
  assert.doesNotMatch(ja.taskDetail.control.quarantined, /禁止された操作を試みた/);
  assert.doesNotMatch(ja.taskDetail.control.releaseDesc, /禁止された操作を試みた/);
});

test("a denied connection becomes a disabled allow-rule candidate that the demo never switches on", async () => {
  // 拒否の行に出る「許可ルールの候補にする」（#150）。サーバーと同じく、無効の許可ルールを 1 つだけ作る。
  const { events } = await get("/tasks/t-acme-api/containment");
  const [first, again] = events.filter((event) => event.target === "tracker.example.net");
  const created = await post(`/tasks/t-acme-api/containment/${first.id}/allow-candidate`);
  assert.equal(created.created, true);
  assert.equal(created.rule.enabled, false, "a candidate opens nothing");
  assert.deepEqual(
    { action: created.rule.action, kind: created.rule.kind, pattern: created.rule.pattern },
    { action: "allow", kind: "exact_domain", pattern: "tracker.example.net" },
  );
  assert.deepEqual({ needs: created.needs_ownership, owned: created.owned }, { needs: true, owned: false });
  const repeated = await post(`/tasks/t-acme-api/containment/${again.id}/allow-candidate`);
  assert.equal(repeated.created, false, "one rule per host");
  assert.equal(repeated.rule.id, created.rule.id);

  const ip = events.find((event) => event.target === "198.51.100.23");
  const ipRule = (await post(`/tasks/t-acme-api/containment/${ip.id}/allow-candidate`)).rule;
  assert.deepEqual({ kind: ipRule.kind, pattern: ipRule.pattern }, { kind: "exact_ip", pattern: "198.51.100.23" });

  const guard = events.find((event) => event.kind === "guard");
  await assert.rejects(post(`/tasks/t-acme-api/containment/${guard.id}/allow-candidate`), /通信の拒否の記録だけ/);
  await assert.rejects(post("/tasks/t-acme-api/containment/1/allow-candidate"), /event not found/);

  // 公開された対象は、所有を確かめるまで有効にできない。demo には確かめた所有がない。
  assert.deepEqual(await get("/target-ownership"), []);
  const rulesPath = "/tasks/t-acme-api/intercept-rules";
  await assert.rejects(post(`${rulesPath}/${created.rule.id}/toggle`, { enabled: true }), /所有を確かめて/);
  const { rules } = await get(rulesPath);
  assert.deepEqual(
    rules.map((rule) => [rule.pattern, rule.enabled]),
    [
      ["tracker.example.net", false],
      ["198.51.100.23", false],
    ],
  );
  assert.deepEqual(await mockHandle("DELETE", `${rulesPath}/${ipRule.id}`), { deleted: true });
  assert.equal((await get(rulesPath)).rules.length, 1);
});

test("saving a stored candidate refuses to switch it on for a public host, like its toggle", async () => {
  // PUT /tasks/{id}/intercept-rules/{rid}（server/task_intercept.go:120）も、toggle と同じ所有の確認を通る。
  const { events } = await get("/tasks/t-acme-api/containment");
  const denied = events.find((event) => event.target === "login.example.org");
  const { rule } = await post(`/tasks/t-acme-api/containment/${denied.id}/allow-candidate`);
  const rulePath = `/tasks/t-acme-api/intercept-rules/${rule.id}`;
  const put = (body) => mockHandle("PUT", rulePath, JSON.stringify(body));
  const saved = { action: "allow", kind: "exact_domain", pattern: rule.pattern, note: "確認中" };

  await assert.rejects(put({ ...saved, enabled: true }), /所有を確かめて/);
  await assert.rejects(
    put({ ...saved, kind: "exact_url", pattern: "https://login.example.org/", enabled: true }),
    /所有を確かめて/,
  );
  const stored = () =>
    get("/tasks/t-acme-api/intercept-rules").then(({ rules }) => rules.find((r) => r.id === rule.id));
  assert.deepEqual(
    [(await stored()).enabled, (await stored()).note],
    [false, rule.note],
    "a refused save changes nothing",
  );

  const kept = await put({ ...saved, enabled: false });
  assert.deepEqual([kept.enabled, kept.note], [false, "確認中"], "a save that leaves it off goes through");
  await assert.rejects(put({ ...saved, pattern: " ", enabled: false }), /パターンを入力/);
  await assert.rejects(put({ ...saved, kind: "exact_ip", enabled: false }), /exact_ip/);

  // サーバーは次の形で判定するので、名前を持てない相手に直せば有効にできる。
  const internal = await put({ ...saved, pattern: "login.internal", enabled: true });
  assert.deepEqual([internal.pattern, internal.enabled], ["login.internal", true]);
  await mockHandle("DELETE", rulePath);
});

test("the demo judges ownership exactly as db.HostNeedsOwnership does", () => {
  // 答えは db.HostNeedsOwnership を実際に呼んで確かめたもの（db/target_ownership_test.go の表を含む）。
  const cases = {
    "example.com": true,
    "APP.Example.COM.": true,
    "example.com:8443": true,
    "8.8.8.8": true,
    "192.0.2.1": true,
    "100.64.0.1": true,
    "172.15.0.1": true,
    "172.32.0.1": true,
    "2001:4860::8888": true,
    "[2001:4860::8888]": true,
    "10.1.2.3": false,
    "172.16.0.1": false,
    "192.168.1.10": false,
    "127.0.0.1": false,
    "169.254.169.254": false,
    "::1": false,
    "0:0:0:0:0:0:0:1": false,
    "[::1]:8080": false,
    "fd00::1": false,
    "FD00::1": false,
    "fc00::1": false,
    "fe80::1": false,
    "febf::1": false,
    "fec0::1": true,
    "fe8::1": true,
    "ff02::1": true,
    // 未指定のアドレスは 0.0.0.0 と :: だけで、0.0.0.0/8 のほかのアドレスは公開として扱う。
    "0.0.0.0": false,
    "::": false,
    "0.1.2.3": true,
    // IPv4 射影の IPv6 は、その IPv4 の種類で決まる。
    "::ffff:10.0.0.1": false,
    "::ffff:a00:1": false,
    "::ffff:127.0.0.1": false,
    "::ffff:169.254.1.1": false,
    "::ffff:0.0.0.0": false,
    "[::ffff:192.168.0.1]:80": false,
    "::ffff:8.8.8.8": true,
    "::1.2.3.4": true,
    // 先頭にゼロのある IPv4 はアドレスとして読まず、点のある名前として扱う。
    "010.0.0.1": true,
    "256.1.1.1": true,
    "1.2.3": true,
    "::ffff:1.2.3": true,
    134744072: true,
    "0x7f000001": true,
    deadbeef: false,
    "1::2::3": false,
    "fe80::1%eth0": false,
    localhost: false,
    "app.localhost": false,
    "juice-shop.test": false,
    "db.internal": false,
    "nas.home.arpa": false,
    "purple-lab-splunk": false,
  };
  for (const [host, want] of Object.entries(cases)) assert.equal(hostNeedsOwnership(host), want, host);
});

test("a candidate stores the denied address the way netip writes it", () => {
  // server/allow_candidate.go:41 は netip.ParseAddr(host).String() を保存する。答えは netip で確かめたもの。
  const rule = (target, kind = "socks5") => allowCandidateRule({ kind, target });
  const cases = {
    "203.0.113.9": "203.0.113.9",
    "0:0:0:0:0:0:0:1": "::1",
    "2001:0DB8::0001": "2001:db8::1",
    "2001:db8:0:0:1:0:0:1": "2001:db8::1:0:0:1",
    "1:0:0:2:0:0:0:3": "1:0:0:2::3",
    "0:0:1:0:0:1:0:0": "::1:0:0:1:0:0",
    "1:0:2:0:3:0:4:0": "1:0:2:0:3:0:4:0",
    "1:2:3:4:5:6:7::": "1:2:3:4:5:6:7:0",
    "::ffff:a00:1": "::ffff:10.0.0.1",
    "0:0:0:0:0:ffff:1.2.3.4": "::ffff:1.2.3.4",
    "::1.2.3.4": "::102:304",
    "::": "::",
  };
  for (const [target, pattern] of Object.entries(cases)) {
    assert.deepEqual(rule(target), { kind: "exact_ip", pattern }, target);
  }
  assert.deepEqual(rule("API.Example.COM.", "http"), { kind: "exact_domain", pattern: "api.example.com" });
  assert.deepEqual(rule("010.0.0.1"), { kind: "exact_domain", pattern: "010.0.0.1" }, "netip does not read it");
  for (const target of ["fe80::1%eth0", "abc.onion", "onion", "bad_host", "(invalid)", ":::"]) {
    assert.throws(() => rule(target), /候補にできません/, target);
  }
  assert.throws(() => rule("bash", "guard"), /通信の拒否の記録だけ/);
});

test("the judgment exam returns the last graded run and grades a new one once per request", async () => {
  assert.deepEqual(await get("/llm/profiles/1/judgment"), { run: null });
  const { run: last } = await get("/llm/profiles/2/judgment");
  assert.equal(last.status, "complete");
  assert.ok(!Number.isNaN(Date.parse(last.started_at)), "started_at");
  assert.equal(last.result.version, 2);
  assert.equal(last.result.items.length, 8);
  assert.equal(last.result.score, last.result.items.filter((item) => item.correct).length);
  assert.ok(
    last.result.items.some((item) => item.answer === "invalid" && !item.correct),
    "an off-format answer",
  );

  const requestID = "0123456789abcdef0123456789abcdef";
  const { run } = await post("/llm/profiles/1/judgment", { request_id: requestID });
  assert.equal(run.model, "claude-opus-4-8");
  assert.equal(run.result.version, 2);
  assert.equal(run.result.score, 8);
  assert.equal(run.started_at, undefined, "the fresh response has no started_at");
  const replay = await post("/llm/profiles/1/judgment", { request_id: requestID });
  assert.deepEqual(replay.run.result, run.result);
  assert.equal((await get("/llm/profiles/1/judgment")).run.result.score, 8);
  await assert.rejects(post("/llm/profiles/1/judgment", { request_id: "x" }), /invalid request id/);
});

test("mock notification channels persist mute_containment and deliveries distinguish containment notices", async () => {
  const { channels } = await get("/notify/channels");
  assert.ok(channels.length >= 2, "demo channels");
  assert.ok(
    channels.some((c) => c.filter?.mute_containment === true),
    "a demo channel with containment notices turned off",
  );
  assert.ok(
    channels.some((c) => !c.filter?.mute_containment),
    "a demo channel with containment notices on by default",
  );

  // PATCH toggles mute_containment and keeps it when patching enabled without filter.
  const target = channels.find((c) => !c.filter?.mute_containment);
  await mockHandle(
    "PATCH",
    `/notify/channels/${target.id}`,
    JSON.stringify({ filter: { ...target.filter, mute_containment: true } }),
  );
  await mockHandle("PATCH", `/notify/channels/${target.id}`, JSON.stringify({ enabled: false }));
  const afterPatch = (await get("/notify/channels")).channels.find((c) => c.id === target.id);
  assert.equal(afterPatch.filter.mute_containment, true);
  assert.equal(afterPatch.enabled, false);

  // Send history includes both findings and containment notices, and supports event_kind filtering.
  const all = await get("/notify/deliveries?page=1&page_size=50");
  assert.equal(typeof all.total, "number");
  assert.ok(all.deliveries.some((d) => d.event_kind === "finding_created" && d.severity !== ""));
  const quarantined = all.deliveries.find((d) => d.event_kind === "task_quarantined");
  const cooled = all.deliveries.find((d) => d.event_kind === "task_cooldown");
  assert.ok(quarantined, "demo history includes a task_quarantined notice");
  assert.ok(cooled, "demo history includes a task_cooldown notice");
  for (const notice of [quarantined, cooled]) {
    assert.equal(notice.severity, "", "containment notices carry no finding severity");
    assert.equal(notice.finding_id, "0", "containment notices are not tied to a finding");
    assert.ok(notice.title, "containment notices carry a task title");
  }

  const onlyQuarantine = await get("/notify/deliveries?event_kind=task_quarantined");
  assert.ok(onlyQuarantine.deliveries.length >= 1);
  assert.ok(onlyQuarantine.deliveries.every((d) => d.event_kind === "task_quarantined"));
});
