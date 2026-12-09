import type { Activity } from "./types";

// History and live responses can overlap or arrive out of order. A persisted
// activity's seq is its identity; replay must not duplicate rows or token totals.
export function mergeActivities(current: Activity[], incoming: Activity[]): Activity[] {
  const bySeq = new Map<number, Activity>();
  for (const activity of current) bySeq.set(activity.seq, activity);
  for (const activity of incoming) bySeq.set(activity.seq, activity);
  return [...bySeq.values()].sort((left, right) => left.seq - right.seq);
}

// mergeBySeq is mergeActivities for the task sessions view: every data source
// (latest page, older page, SSE compensation, live tail) goes through it, so a
// history response can never clobber live records received meanwhile. An empty
// `incoming` returns `current` itself, so React state stays referentially equal.
//
// A live SSE frame lands above the tail almost every time. When both lists are
// already strictly ascending and `incoming` starts above `current`'s last seq, the
// general merge would return exactly `current` followed by `incoming`, so that is
// built directly: one linear pass instead of a Map rebuild and sort per frame.
export function mergeBySeq(current: Activity[], incoming: Activity[]): Activity[] {
  if (!incoming.length) return current;
  const appendsAboveTail = !current.length || current[current.length - 1].seq < incoming[0].seq;
  if (appendsAboveTail && isStrictlyAscending(incoming) && isStrictlyAscending(current)) {
    return current.concat(incoming);
  }
  return mergeActivities(current, incoming);
}

// isStrictlyAscending reads each seq once. `<` is false for NaN and for 0 against
// -0 (which a Map treats as one key), so such lists take the general path.
function isStrictlyAscending(list: Activity[]): boolean {
  if (!list.length) return true;
  let previous = list[0].seq;
  for (let i = 1; i < list.length; i++) {
    const seq = list[i].seq;
    if (!(previous < seq)) return false;
    previous = seq;
  }
  return true;
}
