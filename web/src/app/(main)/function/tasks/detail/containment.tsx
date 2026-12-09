"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { DATE_LOCALE } from "@/i18n/config";
import { api } from "@/lib/api";
import { candidateOutcome, canProposeAllowRule, containmentKindLabel } from "@/lib/containment";

type Report = Awaited<ReturnType<typeof api.taskContainment>>;
type Candidate = Awaited<ReturnType<typeof api.taskAllowCandidate>>;

// The task's rule card listens for this, so a new candidate shows up without reloading the page.
export const TASK_INTERCEPT_RULES_CHANGED = "task-intercept-rules-changed";

// 履歴は最大 50 件で、日をまたぐことがある。ブラウザーの言語ではなく画面の言語で、日付も付けて出す。
function eventTime(iso: string) {
  return new Date(iso).toLocaleString(DATE_LOCALE, {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

const ownershipLink = (
  <Link href="/system/intercept/ownership" className="underline">
    所有の確認
  </Link>
);

// 候補を作った結果の知らせ。すでに有効なルールなら、有効にするよう勧めず、それでも断られた理由を書く。
function CandidateMessage({ target, result, error }: { target: string; result?: Candidate; error?: string }) {
  if (error || !result) return <>{`${target} を許可ルールの候補にできませんでした: ${error ?? ""}`}</>;
  const unowned = result.needs_ownership && !result.owned;
  if (candidateOutcome(result) === "enabled") {
    return unowned ? (
      <>
        {target} の許可ルールは、すでに有効です。公開された対象なので、{ownershipLink}
        が済むまでは、有効なルールがあっても接続は断られます。
      </>
    ) : (
      <>
        {target}{" "}
        の許可ルールは、すでに有効です。この拒否は、ルールを有効にする前か、冷却中に記録されたものと考えられます。
      </>
    );
  }
  return (
    <>
      {target}{" "}
      {candidateOutcome(result) === "created" ? "を無効のまま許可ルールの候補に加えました" : "の許可ルールは、すでにあります"}
      。タスクの許可ルールの一覧で内容を確かめてから、有効にしてください。
      {unowned && <> 公開された対象なので、{ownershipLink}が済むまで有効にできません。</>}
    </>
  );
}

export function TaskContainment({ id }: { id: string }) {
  const [report, setReport] = useState<Report>();
  const [failed, setFailed] = useState(false);
  const [candidate, setCandidate] = useState<{ target: string; result?: Candidate; error?: string }>();
  const [busyEvent, setBusyEvent] = useState<number>();
  async function proposeAllowRule(eventId: number, target: string) {
    setBusyEvent(eventId);
    try {
      const result = await api.taskAllowCandidate(id, eventId);
      setCandidate({ target, result });
      window.dispatchEvent(new Event(TASK_INTERCEPT_RULES_CHANGED));
    } catch (e) {
      setCandidate({ target, error: (e as Error).message });
    } finally {
      setBusyEvent(undefined);
    }
  }
  useEffect(() => {
    let active = true;
    let pending = false;
    setReport(undefined);
    setFailed(false);
    setCandidate(undefined);
    const refresh = async () => {
      if (pending) return;
      pending = true;
      try {
        const data = await api.taskContainment(id);
        if (active) { setReport(data); setFailed(false); }
      } catch { if (active) setFailed(true); }
      finally { pending = false; }
    };
    void refresh();
    const timer = setInterval(refresh, 5000);
    return () => { active = false; clearInterval(timer); };
  }, [id]);
  if (!report?.events.length && report?.stage !== "cooling" && !failed) return null;
  return (
    <section className="space-y-1 text-sm" aria-label="通信と操作の拒否">
      {failed && <p role="status">遮断の履歴を更新できませんでした。</p>}
      {report?.stage === "cooling" && <p role="status">冷却中のため、このタスクの通信は遮断されています。</p>}
      {candidate && (
        <p role="status">
          <CandidateMessage {...candidate} />
        </p>
      )}
      {report && report.events.length > 0 && (
        <details><summary>通信と操作の拒否履歴（直近 {report.events.length} 件）</summary>
          <ul className="max-h-60 overflow-y-auto">
            {report.events.map((item) => (
              <li key={item.id} className="border-b py-1">
                <time dateTime={item.time}>{eventTime(item.time)}</time>{" "}
                {containmentKindLabel(item.kind)} {item.target} · {item.reason}
                {item.stage === "cooling" && "（冷却開始）"}
                {item.stage === "quarantined" && "（隔離）"}
                {canProposeAllowRule(item) && (
                  <button
                    type="button"
                    className="ml-2 underline disabled:opacity-50"
                    disabled={busyEvent !== undefined}
                    onClick={() => void proposeAllowRule(item.id, item.target)}
                  >
                    許可ルールの候補にする
                  </button>
                )}
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}
