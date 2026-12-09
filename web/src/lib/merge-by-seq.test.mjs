import { mergeBySeq } from "./activity-merge.ts";
import assert from "node:assert/strict";
import test from "node:test";

// referenceMergeBySeq is the implementation the sessions tab used before the
// append fast path, copied verbatim. mergeBySeq must stay indistinguishable from it.
function referenceMergeBySeq(current, incoming) {
  if (!incoming.length) return current;
  const bySeq = new Map();
  for (const a of current) bySeq.set(a.seq, a);
  for (const a of incoming) bySeq.set(a.seq, a);
  return [...bySeq.values()].sort((p, q) => p.seq - q.seq);
}

// mulberry32: a small seeded generator, so every failing case can be replayed.
function rng(seed) {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

let nextId = 0;
const activity = (seq) => Object.freeze({ seq, kind: "text", worker: "main", ts: "t", summary: "", id: nextId++ });
const int = (r, n) => Math.floor(r() * n);
const freeze = (list) => Object.freeze(list.map(activity));

// Lists cover the shapes the sessions tab can hold or receive: strictly ascending
// with gaps (normal pages), sorted with duplicates, any order with duplicates, and
// rare edge values (0 / -0, a NaN seq) that only the slow path should ever see.
function seqList(r, length, base) {
  const shape = int(r, 4);
  const seqs = [];
  let seq = base;
  for (let i = 0; i < length; i++) {
    if (shape === 0) seq += 1 + int(r, 3);
    else if (shape === 1) seq += int(r, 2);
    else seq = base + int(r, length * 2 + 1);
    seqs.push(seq);
  }
  if (shape === 3 && length > 0) {
    const edges = [0, -0, Number.NaN];
    seqs[int(r, length)] = edges[int(r, edges.length)];
  }
  return seqs;
}

function incomingSeqs(r, current) {
  const last = current.length ? current[current.length - 1] : 0;
  const pick = () => (current.length ? current[int(r, current.length)] : int(r, 5));
  switch (int(r, 8)) {
    case 0:
      return [];
    case 1:
      return [last + 1 + int(r, 3)]; // live tail: the common SSE frame
    case 2:
      return [last]; // replay of the newest frame
    case 3:
      return [pick()]; // a frame that lands in the middle
    case 4:
      return [last - 1 - int(r, 5)]; // late frame below the tail
    case 5:
      return seqList(r, 1 + int(r, 6), last + 1); // batch above the tail, any shape
    case 6:
      return [last + 2, last + 1]; // above the tail but out of order
    default:
      return seqList(r, int(r, 12), Math.max(0, last - 6)); // compensation overlapping the tail
  }
}

function assertSameAsReference(current, incoming, label) {
  const got = mergeBySeq(current, incoming);
  const want = referenceMergeBySeq(current, incoming);
  assert.equal(got.length, want.length, `${label}: length`);
  for (let i = 0; i < want.length; i++) {
    assert.equal(got[i], want[i], `${label}: element ${i} must be the same object`);
  }
  if (incoming.length) {
    assert.notEqual(got, current, `${label}: a non-empty merge must return a new array`);
    assert.notEqual(got, incoming, `${label}: a non-empty merge must return a new array`);
  } else {
    assert.equal(got, current, `${label}: an empty merge must return current itself`);
  }
}

test("mergeBySeq matches the previous implementation on generated inputs", () => {
  for (let seed = 1; seed <= 200; seed++) {
    const r = rng(seed);
    for (let round = 0; round < 100; round++) {
      const currentSeqs = seqList(r, int(r, 40), int(r, 3));
      const current = freeze(currentSeqs);
      const incoming = freeze(incomingSeqs(r, currentSeqs));
      assertSameAsReference(
        current,
        incoming,
        `seed=${seed} round=${round} current=[${currentSeqs}] incoming=[${incoming.map((a) => a.seq)}]`,
      );
    }
  }
});

test("a stream of live frames with trimming matches the previous implementation", () => {
  for (let seed = 1; seed <= 50; seed++) {
    const r = rng(seed);
    let got = freeze(seqList(r, int(r, 20), 1));
    let want = got;
    for (let step = 0; step < 300; step++) {
      const last = want.length ? want[want.length - 1].seq : 0;
      const incoming = freeze(
        int(r, 10) === 0
          ? incomingSeqs(
              r,
              want.map((a) => a.seq),
            )
          : [last + 1 + int(r, 2)],
      );
      got = mergeBySeq(got, incoming);
      want = referenceMergeBySeq(want, incoming);
      if (got.length > 64) got = got.slice(got.length - 64);
      if (want.length > 64) want = want.slice(want.length - 64);
      assert.deepEqual(
        got.map((a) => a.id),
        want.map((a) => a.id),
        `seed=${seed} step=${step}`,
      );
    }
  }
});

// countingList builds activities whose seq getter counts reads, so the test can
// bound how much work a merge does without timing anything.
function countingList(seqs, counter) {
  return seqs.map((seq) =>
    Object.freeze({
      get seq() {
        counter.reads++;
        return seq;
      },
      kind: "text",
    }),
  );
}

test("appending frames above the tail reads each seq at most once", () => {
  const size = 4000;
  for (const added of [1, 3]) {
    const counter = { reads: 0 };
    const current = Object.freeze(
      countingList(
        Array.from({ length: size }, (_, i) => i + 1),
        counter,
      ),
    );
    const incoming = Object.freeze(
      countingList(
        Array.from({ length: added }, (_, i) => size + 1 + i),
        counter,
      ),
    );
    counter.reads = 0;
    const merged = mergeBySeq(current, incoming);
    assert.equal(merged.length, size + added);
    // A linear check of both lists plus the two boundary reads. Rebuilding through a
    // Map and sorting reads every seq at least three times.
    assert.ok(
      counter.reads <= size + added + 2,
      `added=${added}: ${counter.reads} seq reads, want at most ${size + added + 2}`,
    );
  }
});
