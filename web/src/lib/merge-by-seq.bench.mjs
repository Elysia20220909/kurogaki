// Benchmark for mergeBySeq on the sessions tab's live path. Not part of the test run.
//
//   node src/lib/merge-by-seq.bench.mjs
//
// Scenario (fixed): a session holds N activities with ascending seq; one SSE frame
// arrives per event with the next seq, and the list is trimmed back to N the way the
// live handler trims to MAX_KEEP (N=4000 is that cap in sessions-tab.tsx). A second
// scenario feeds a 50-frame compensation batch that overlaps the tail, which must
// keep taking the general path. Each case warms up, then times every event; the
// median and p95 are per event, in microseconds.
import { mergeBySeq } from "./activity-merge.ts";

// referenceMergeBySeq is the implementation before the append fast path.
function referenceMergeBySeq(current, incoming) {
  if (!incoming.length) return current;
  const bySeq = new Map();
  for (const a of current) bySeq.set(a.seq, a);
  for (const a of incoming) bySeq.set(a.seq, a);
  return [...bySeq.values()].sort((p, q) => p.seq - q.seq);
}

const WARMUP = 2000;
const EVENTS = 20000;

const activity = (seq) => ({ seq, kind: "text", worker: "main", ts: "2026-01-01T00:00:00Z", summary: "x".repeat(80) });

function run(merge, size, makeIncoming, advance) {
  let items = Array.from({ length: size }, (_, i) => activity(i + 1));
  let next = size + 1;
  const times = [];
  for (let e = 0; e < WARMUP + EVENTS; e++) {
    const incoming = makeIncoming(next);
    next += advance;
    const start = process.hrtime.bigint();
    items = merge(items, incoming);
    if (items.length > size) items = items.slice(items.length - size);
    const micros = Number(process.hrtime.bigint() - start) / 1000;
    if (e >= WARMUP) times.push(micros);
  }
  times.sort((a, b) => a - b);
  return { median: times[times.length >> 1], p95: times[Math.floor(times.length * 0.95)] };
}

const scenarios = [
  // [name, frames for the next seq, how far the next seq moves per event]
  ["live frame", (next) => [activity(next)], 1],
  ["compensation 50 (overlapping)", (next) => Array.from({ length: 50 }, (_, i) => activity(next - 25 + i)), 25],
];

for (const [name, makeIncoming, advance] of scenarios) {
  for (const size of [500, 2000, 4000]) {
    const before = run(referenceMergeBySeq, size, makeIncoming, advance);
    const after = run(mergeBySeq, size, makeIncoming, advance);
    console.log(
      `${name} N=${size}: before median ${before.median.toFixed(1)}us p95 ${before.p95.toFixed(1)}us | ` +
        `after median ${after.median.toFixed(1)}us p95 ${after.p95.toFixed(1)}us | ` +
        `median x${(before.median / after.median).toFixed(1)}`,
    );
  }
}
