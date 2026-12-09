// Benchmark comparing full groupSteps vs incremental updateGroupedSteps (#243).
// Not part of the unit test run:
//   node src/lib/transcript-groups.bench.mjs
import { groupSteps, updateGroupedSteps } from "./transcript-groups.ts";

const WARMUP = 200;
const EVENTS = 1000;

function makeStep(seq) {
  let kind = "thinking";
  let toolUseId;
  if (seq % 3 === 0) {
    kind = "tool_result";
    toolUseId = `id-${seq - 2}`;
  } else if (seq % 3 === 1) {
    kind = "tool_use";
    toolUseId = `id-${seq}`;
  }
  return {
    seq,
    worker: "work#1",
    ts: "2026-12-06T00:00:00Z",
    kind,
    tool: kind.startsWith("tool") ? "Bash" : undefined,
    tool_use_id: toolUseId,
    summary: `step-${seq}`,
  };
}

function measure(size) {
  const base = Array.from({ length: size }, (_, i) => makeStep(i + 1));
  const fullTimes = [];
  const incTimes = [];

  let itemsFull = base.slice();
  let itemsInc = base.slice();
  let snap = updateGroupedSteps(null, itemsInc, false);

  for (let i = 0; i < WARMUP + EVENTS; i++) {
    const next = makeStep(size + i + 1);
    itemsFull = itemsFull.concat([next]);
    const t0 = process.hrtime.bigint();
    groupSteps(itemsFull, false);
    const dtFull = Number(process.hrtime.bigint() - t0) / 1000;

    itemsInc = itemsInc.concat([next]);
    const t1 = process.hrtime.bigint();
    snap = updateGroupedSteps(snap, itemsInc, false);
    const dtInc = Number(process.hrtime.bigint() - t1) / 1000;

    if (i >= WARMUP) {
      fullTimes.push(dtFull);
      incTimes.push(dtInc);
    }
  }
  fullTimes.sort((a, b) => a - b);
  incTimes.sort((a, b) => a - b);
  const medFull = fullTimes[fullTimes.length >> 1];
  const p95Full = fullTimes[Math.floor(fullTimes.length * 0.95)];
  const medInc = incTimes[incTimes.length >> 1];
  const p95Inc = incTimes[Math.floor(incTimes.length * 0.95)];
  console.log(
    `N=${size}: full median ${medFull.toFixed(1)}us p95 ${p95Full.toFixed(1)}us | ` +
      `incremental median ${medInc.toFixed(1)}us p95 ${p95Inc.toFixed(1)}us | ` +
      `median x${(medFull / Math.max(medInc, 0.01)).toFixed(1)}`,
  );
}

for (const n of [500, 2000, 4000]) {
  measure(n);
}
