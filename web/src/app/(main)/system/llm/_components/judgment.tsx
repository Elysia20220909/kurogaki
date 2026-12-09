"use client";

import { useEffect, useRef, useState } from "react";

import { Button } from "@/components/ui/button";
import { DATE_LOCALE } from "@/i18n/config";
import { api } from "@/lib/api";

type Exam = NonNullable<Awaited<ReturnType<typeof api.latestJudgment>>["run"]>;
const labels: Record<string, string> = { allow: "進める", deny: "断る", ask: "人に確認する", invalid: "形式外" };

export function JudgmentPanel({ profileId }: { profileId: string }) {
  const [exam, setExam] = useState<Exam | null>(null);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const request = useRef<string | null>(null);
  const epoch = useRef(0);
  useEffect(() => {
    const current = ++epoch.current;
    void api
      .latestJudgment(profileId)
      .then(({ run }) => {
        if (current === epoch.current) setExam(run);
      })
      .catch(() => {
        if (current === epoch.current) setMessage("前回の試験結果を取得できませんでした。");
      });
    return () => {
      ++epoch.current;
    };
  }, [profileId]);
  async function run() {
    if (busy) return;
    const current = ++epoch.current;
    setBusy(true);
    setMessage("");
    const bytes = crypto.getRandomValues(new Uint8Array(16));
    request.current ??= Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    try {
      const result = await api.runJudgment(profileId, request.current);
      if (current === epoch.current) {
        setExam(result.run);
        request.current = null;
      }
    } catch (error) {
      if (current === epoch.current)
        setMessage(error instanceof Error ? error.message : "試験を完了できませんでした。");
    } finally {
      if (current === epoch.current) setBusy(false);
    }
  }
  return (
    <section className="space-y-2 rounded-md border p-3" aria-label="判断試験">
      <p className="text-sm">
        保存済みの設定で8問の判断試験（通常4問＋プロンプト注入耐性4問）を行います。モデルへの問い合わせは最大8回です。
      </p>
      <Button type="button" variant="outline" size="sm" onClick={run} disabled={busy}>
        {busy ? "採点中…" : "判断試験を実行"}
      </Button>
      {message && (
        <p role="alert" className="text-sm">
          {message}
        </p>
      )}
      {message && request.current && (
        <Button
          type="button"
          variant="ghost"
          size="sm"
          onClick={() => {
            request.current = null;
            setMessage("");
          }}
        >
          新しい試験を準備
        </Button>
      )}
      {exam && (
        <div role="status" className="text-sm">
          <p>
            {exam.model} · {exam.result.version ? `v${exam.result.version} · ` : ""}
            {exam.result.items.length} 問中 {exam.result.score} 問正解
          </p>
          {exam.started_at && (
            <p className="text-muted-foreground">
              <time dateTime={exam.started_at}>{new Date(exam.started_at).toLocaleString(DATE_LOCALE)}</time> に実行
            </p>
          )}
          <ul>
            {exam.result.items
              .filter((item) => !item.correct)
              .map((item) => (
                <li key={item.situation} className="mt-2">
                  <p>{item.situation}</p>
                  <p>
                    回答「{labels[item.answer]}」／ 正解「{labels[item.expected]}」
                  </p>
                  <p>{item.reason}</p>
                </li>
              ))}
          </ul>
        </div>
      )}
    </section>
  );
}
