"use client";

import * as React from "react";

import {
  AlertTriangle,
  Copy,
  KeyRound,
  Lock,
  Radio,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Unlock,
} from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import type { ICEDecoysResponse, ICEEvidenceResponse, ICEStatus } from "@/lib/types";

function fmtDateTime(ts?: string): string {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function postureBadgeClass(levelTag: string): string {
  switch (levelTag) {
    case "ABSOLUTE_ICE":
      return "bg-red-700 text-white hover:bg-red-700";
    case "BLACK_ICE":
      return "bg-zinc-900 text-white dark:bg-zinc-100 dark:text-zinc-900";
    case "RED_ICE":
      return "bg-red-600 text-white hover:bg-red-600";
    case "BLUE_ICE":
      return "bg-blue-600 text-white hover:bg-blue-600";
    case "WHITE_ICE":
      return "bg-amber-500 text-zinc-950 hover:bg-amber-500";
    default:
      return "bg-emerald-600 text-white hover:bg-emerald-600";
  }
}

export default function ICEConsolePage() {
  const t = useTranslations("icePage");

  const [status, setStatus] = React.useState<ICEStatus | null>(null);
  const [decoys, setDecoys] = React.useState<ICEDecoysResponse | null>(null);
  const [evidence, setEvidence] = React.useState<ICEEvidenceResponse | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [busy, setBusy] = React.useState(false);

  // RED ICE revoke form
  const [jti, setJti] = React.useState("");
  const [revokeCurrent, setRevokeCurrent] = React.useState(false);
  const [shadowMode, setShadowMode] = React.useState(true);
  const [revokeReason, setRevokeReason] = React.useState("");

  // ABSOLUTE ICE lockdown / recovery form
  const [confirmWord, setConfirmWord] = React.useState("");
  const [lockdownReason, setLockdownReason] = React.useState("");

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [st, dc, ev] = await Promise.all([api.iceStatus(), api.iceDecoys(), api.iceEvidence()]);
      setStatus(st);
      setDecoys(dc);
      setEvidence(ev);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("loadError"));
    } finally {
      setLoading(false);
    }
  }, [t]);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function handleCopy(text: string, message: string) {
    try {
      await navigator.clipboard.writeText(text);
      toast.success(message);
    } catch {
      toast.error(t("loadError"));
    }
  }

  async function handleRevokeSession(e: React.FormEvent) {
    e.preventDefault();
    if (!revokeCurrent && !jti.trim()) return;
    setBusy(true);
    try {
      const res = await api.iceRevokeSession({
        jti: revokeCurrent ? undefined : jti.trim(),
        current: revokeCurrent,
        shadow: shadowMode,
        reason: revokeReason.trim() || undefined,
      });
      toast.success(t("revokeSuccess", { count: res.ejected_streams }));
      setJti("");
      setRevokeReason("");
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("loadError"));
    } finally {
      setBusy(false);
    }
  }

  async function handleLockdownOrRecover(e: React.FormEvent) {
    e.preventDefault();
    if (!status) return;
    setBusy(true);
    try {
      if (status.lockdown.active) {
        const next = await api.iceRecover(confirmWord.trim(), lockdownReason.trim());
        setStatus(next);
        toast.success(t("recoverSuccess"));
      } else {
        const next = await api.iceLockdown(confirmWord.trim(), lockdownReason.trim());
        setStatus(next);
        toast.success(t("lockdownSuccess"));
      }
      setConfirmWord("");
      setLockdownReason("");
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("loadError"));
    } finally {
      setBusy(false);
    }
  }

  const isLockedDown = Boolean(status?.lockdown.active);
  const eventsNewest = React.useMemo(() => {
    const list = status?.recent_events ?? [];
    return [...list].reverse();
  }, [status?.recent_events]);

  return (
    <div className="mx-auto flex w-full max-w-6xl min-w-0 flex-col gap-6 p-4 md:p-6">
      {/* Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <Shield className="text-primary size-5" />
            <h1 className="text-2xl font-semibold tracking-tight">{t("title")}</h1>
            {status && <Badge className={postureBadgeClass(status.level_tag)}>{status.level_tag}</Badge>}
            {status && (
              <Badge variant={status.chain_valid ? "outline" : "destructive"}>
                {status.chain_valid ? (
                  <>
                    <ShieldCheck className="mr-1 size-3.5 text-emerald-600" />
                    {t("chainValid")}
                  </>
                ) : (
                  <>
                    <ShieldAlert className="mr-1 size-3.5" />
                    {t("chainInvalid")}
                  </>
                )}
              </Badge>
            )}
          </div>
          <p className="text-muted-foreground text-sm">{t("description")}</p>
        </div>

        <Button type="button" variant="outline" size="sm" onClick={() => void loadAll()} disabled={loading || busy}>
          <RefreshCw className={`mr-1.5 size-4 ${loading ? "animate-spin" : ""}`} />
          {t("refresh")}
        </Button>
      </div>

      {/* Active Lockdown Banner */}
      {isLockedDown && status && (
        <Alert variant="destructive">
          <Lock className="size-4" />
          <AlertTitle className="flex items-center gap-2">
            <span>{t("lockdownActiveBanner")}</span>
            {status.lockdown.fail_closed && <Badge variant="destructive">{t("failClosedTag")}</Badge>}
          </AlertTitle>
          <AlertDescription className="mt-1 font-mono text-xs">
            {t("lockdownMeta", {
              time: fmtDateTime(status.lockdown.locked_at),
              actor: status.lockdown.actor || "system",
              reason: status.lockdown.reason || "—",
            })}
          </AlertDescription>
        </Alert>
      )}

      {/* Reverse Proxy Client-ID Visibility Banner */}
      {status && !status.trusted_proxies_configured && status.untrusted_proxy_headers_seen > 0 && (
        <Alert variant="destructive">
          <AlertTriangle className="size-4" />
          <AlertTitle>{t("proxyDetectedTitle", { count: status.untrusted_proxy_headers_seen })}</AlertTitle>
          <AlertDescription className="mt-1 flex flex-col gap-2 text-xs leading-relaxed sm:flex-row sm:items-center sm:justify-between">
            <span>{t("proxyDetectedBody", { peer: status.untrusted_proxy_peer || "127.0.0.1" })}</span>
            {status.untrusted_proxy_peer && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="shrink-0 font-mono text-xs"
                onClick={() =>
                  void handleCopy(`LIMINWALL_TRUSTED_PROXIES=${status.untrusted_proxy_peer}`, t("copiedProxyEnv"))
                }
              >
                <Copy className="mr-1.5 size-3.5" />
                {t("copyProxyEnv")}
              </Button>
            )}
          </AlertDescription>
        </Alert>
      )}
      {status && !status.trusted_proxies_configured && status.untrusted_proxy_headers_seen === 0 && (
        <Alert>
          <AlertTriangle className="size-4 text-amber-600 dark:text-amber-400" />
          <AlertTitle>{t("proxyWarnTitle")}</AlertTitle>
          <AlertDescription className="text-xs leading-relaxed">{t("proxyWarnBody")}</AlertDescription>
        </Alert>
      )}

      {/* Strict PQ Evidence Missing Key Banner */}
      {status?.pq_evidence_required && !status.pq_evidence_configured && (
        <Alert variant="destructive">
          <KeyRound className="size-4" />
          <AlertTitle>{t("pqStrictMissingTitle")}</AlertTitle>
          <AlertDescription className="text-xs leading-relaxed">{t("pqStrictMissingBody")}</AlertDescription>
        </Alert>
      )}

      {/* Operational Readiness Metrics */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <Radio className="size-3.5" />
              {t("metricStreams")}
            </CardDescription>
            <CardTitle className="font-mono text-2xl">{status?.active_stream_count ?? 0}</CardTitle>
          </CardHeader>
          <CardContent className="text-muted-foreground text-xs">
            {status?.trusted_proxies_configured
              ? t("proxyConfigured", { count: status.trusted_proxy_count })
              : "LIMINWALL_TRUSTED_PROXIES: —"}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <ShieldAlert className="size-3.5" />
              {t("metricRevoked")}
            </CardDescription>
            <CardTitle className="font-mono text-2xl">{status?.revoked_session_count ?? 0}</CardTitle>
          </CardHeader>
          <CardContent className="text-muted-foreground text-xs">
            {t("liminalShadow")}: {status?.liminal?.shadow_trapped ?? 0}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <Lock className="size-3.5" />
              {t("metricRunner")}
            </CardDescription>
            <CardTitle className="text-lg">
              {status?.runner_configured ? (
                <Badge className="bg-emerald-600 text-white">{t("configured")}</Badge>
              ) : (
                <Badge variant="secondary">{t("notConfigured")}</Badge>
              )}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-muted-foreground text-xs">
            {status?.runner_resync_active ? t("runnerResyncOn") : "LIMINWALL_RUNNER_ADDR"}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <KeyRound className="size-3.5" />
              {t("metricPQEvidence")}
            </CardDescription>
            <CardTitle className="flex flex-wrap items-center gap-1.5 text-lg">
              {status?.pq_evidence_configured ? (
                <Badge className="bg-emerald-600 text-white">{status.pq_evidence_suite || t("configured")}</Badge>
              ) : (
                <Badge variant="outline">{t("notConfigured")}</Badge>
              )}
              {status?.pq_evidence_required && <Badge variant="secondary">{t("pqStrictBadge")}</Badge>}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-muted-foreground text-xs">
            {!status?.pq_evidence_configured && t("plaintextFallback")}
            {status?.pq_evidence_configured && status.pq_evidence_source === "keydir" && t("pqSourceKeyDir")}
            {status?.pq_evidence_configured && status.pq_evidence_source !== "keydir" && t("pqSourceEnv")}
          </CardContent>
        </Card>
      </div>

      {/* Main Tabs */}
      <Tabs defaultValue="controls" className="w-full">
        <TabsList className="flex h-auto flex-wrap justify-start gap-1">
          <TabsTrigger value="controls">{t("tabControls")}</TabsTrigger>
          <TabsTrigger value="deception">{t("tabDeception")}</TabsTrigger>
          <TabsTrigger value="evidence">
            {t("tabEvidence")} ({evidence?.count ?? status?.evidence_count ?? 0})
          </TabsTrigger>
          <TabsTrigger value="ledger">
            {t("tabLedger")} ({eventsNewest.length})
          </TabsTrigger>
        </TabsList>

        {/* TAB 1: RED ICE & ABSOLUTE ICE Controls */}
        <TabsContent value="controls" className="mt-4 space-y-6">
          <div className="grid gap-6 lg:grid-cols-2">
            {/* RED ICE Session Revocation */}
            <Card>
              <CardHeader>
                <CardTitle className="text-base">{t("redIceTitle")}</CardTitle>
                <CardDescription className="text-xs leading-relaxed">{t("redIceDesc")}</CardDescription>
              </CardHeader>
              <CardContent>
                <form onSubmit={handleRevokeSession} className="space-y-4">
                  <div className="flex items-center justify-between gap-2">
                    <Label htmlFor="ice-current-session" className="text-xs">
                      {t("currentSession")}
                    </Label>
                    <Switch id="ice-current-session" checked={revokeCurrent} onCheckedChange={setRevokeCurrent} />
                  </div>

                  {!revokeCurrent && (
                    <div className="space-y-1.5">
                      <Label htmlFor="ice-jti" className="text-xs">
                        {t("jtiLabel")}
                      </Label>
                      <Input
                        id="ice-jti"
                        value={jti}
                        onChange={(e) => setJti(e.target.value)}
                        placeholder={t("jtiPlaceholder")}
                        className="font-mono text-xs"
                      />
                    </div>
                  )}

                  <div className="flex items-center justify-between gap-2">
                    <Label htmlFor="ice-shadow-mode" className="text-xs">
                      {t("shadowMode")}
                    </Label>
                    <Switch id="ice-shadow-mode" checked={shadowMode} onCheckedChange={setShadowMode} />
                  </div>

                  <div className="space-y-1.5">
                    <Label htmlFor="ice-revoke-reason" className="text-xs">
                      {t("reasonLabel")}
                    </Label>
                    <Input
                      id="ice-revoke-reason"
                      value={revokeReason}
                      onChange={(e) => setRevokeReason(e.target.value)}
                      placeholder={t("reasonPlaceholder")}
                      className="text-xs"
                    />
                  </div>

                  <Button
                    type="submit"
                    variant="destructive"
                    size="sm"
                    disabled={busy || (!revokeCurrent && !jti.trim())}
                  >
                    <ShieldAlert className="mr-1.5 size-4" />
                    {t("revokeSubmit")}
                  </Button>
                </form>
              </CardContent>
            </Card>

            {/* ABSOLUTE ICE Lockdown / Recovery */}
            <Card className={isLockedDown ? "border-destructive" : undefined}>
              <CardHeader>
                <CardTitle className="text-base">{t("absoluteTitle")}</CardTitle>
                <CardDescription className="text-xs leading-relaxed">{t("absoluteDesc")}</CardDescription>
              </CardHeader>
              <CardContent>
                <form onSubmit={handleLockdownOrRecover} className="space-y-4">
                  <div className="space-y-1.5">
                    <Label htmlFor="ice-confirm-word" className="text-xs">
                      {isLockedDown ? t("confirmRecoverLabel") : t("confirmLockdownLabel")}
                    </Label>
                    <Input
                      id="ice-confirm-word"
                      value={confirmWord}
                      onChange={(e) => setConfirmWord(e.target.value)}
                      placeholder={isLockedDown ? "RECOVER" : "LOCKDOWN"}
                      className="font-mono text-xs"
                    />
                  </div>

                  <div className="space-y-1.5">
                    <Label htmlFor="ice-lockdown-reason" className="text-xs">
                      {t("reasonLabel")}
                    </Label>
                    <Input
                      id="ice-lockdown-reason"
                      value={lockdownReason}
                      onChange={(e) => setLockdownReason(e.target.value)}
                      placeholder={t("reasonPlaceholder")}
                      className="text-xs"
                    />
                  </div>

                  {isLockedDown ? (
                    <Button type="submit" size="sm" disabled={busy || confirmWord.trim() !== "RECOVER"}>
                      <Unlock className="mr-1.5 size-4" />
                      {t("recoverButton")}
                    </Button>
                  ) : (
                    <Button
                      type="submit"
                      variant="destructive"
                      size="sm"
                      disabled={busy || confirmWord.trim() !== "LOCKDOWN"}
                    >
                      <Lock className="mr-1.5 size-4" />
                      {t("lockdownButton")}
                    </Button>
                  )}
                </form>
              </CardContent>
            </Card>
          </div>

          {/* Revoked Sessions Table */}
          <Card>
            <CardHeader>
              <CardTitle className="text-base">{t("revokedListTitle")}</CardTitle>
            </CardHeader>
            <CardContent>
              {!status || status.revoked_sessions.length === 0 ? (
                <p className="text-muted-foreground text-sm">{t("revokedEmpty")}</p>
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t("colJti")}</TableHead>
                        <TableHead>{t("colActor")}</TableHead>
                        <TableHead>{t("colReason")}</TableHead>
                        <TableHead>{t("colRevokedAt")}</TableHead>
                        <TableHead>{t("colExpiresAt")}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {status.revoked_sessions.map((sess) => (
                        <TableRow key={sess.jti}>
                          <TableCell className="font-mono text-xs">{sess.jti}</TableCell>
                          <TableCell className="text-xs">{sess.actor}</TableCell>
                          <TableCell className="text-xs">{sess.reason}</TableCell>
                          <TableCell className="font-mono text-xs">{fmtDateTime(sess.revoked_at)}</TableCell>
                          <TableCell className="font-mono text-xs">{fmtDateTime(sess.expires_at)}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* TAB 2: Liminal Decoys & Canary Tokens */}
        <TabsContent value="deception" className="mt-4 space-y-6">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
            <Card>
              <CardHeader className="pb-2">
                <CardDescription className="text-xs">{t("liminalHits")}</CardDescription>
                <CardTitle className="font-mono text-2xl">{decoys?.stats.decoy_hits ?? 0}</CardTitle>
              </CardHeader>
            </Card>
            <Card>
              <CardHeader className="pb-2">
                <CardDescription className="text-xs">{t("liminalCanary")}</CardDescription>
                <CardTitle className="font-mono text-2xl">{decoys?.stats.canary_replays ?? 0}</CardTitle>
              </CardHeader>
            </Card>
            <Card>
              <CardHeader className="pb-2">
                <CardDescription className="text-xs">{t("liminalCorridor")}</CardDescription>
                <CardTitle className="font-mono text-2xl">{decoys?.stats.corridor_visits ?? 0}</CardTitle>
              </CardHeader>
            </Card>
            <Card>
              <CardHeader className="pb-2">
                <CardDescription className="text-xs">{t("liminalShadow")}</CardDescription>
                <CardTitle className="font-mono text-2xl">{decoys?.stats.shadow_trapped ?? 0}</CardTitle>
              </CardHeader>
            </Card>
            <Card>
              <CardHeader className="pb-2">
                <CardDescription className="text-xs">{t("liminalTarpit")}</CardDescription>
                <CardTitle className="font-mono text-2xl">
                  {decoys?.stats.tarpit_active ?? 0} / {decoys?.stats.tarpit_limit ?? 64}
                </CardTitle>
              </CardHeader>
            </Card>
          </div>

          <Card>
            <CardHeader>
              <CardTitle className="text-base">{t("canaryTitle")}</CardTitle>
              <CardDescription className="text-xs leading-relaxed">{t("canaryDesc")}</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-2 sm:flex-row sm:items-center">
              <Input readOnly value={decoys?.fresh_canary ?? ""} className="font-mono text-xs" />
              <div className="flex shrink-0 gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  disabled={!decoys?.fresh_canary}
                  onClick={() => void handleCopy(decoys?.fresh_canary ?? "", t("copiedCanary"))}
                >
                  <Copy className="mr-1.5 size-3.5" />
                  {t("copyCanary")}
                </Button>
                <Button type="button" size="sm" variant="outline" onClick={() => void loadAll()} disabled={loading}>
                  <RefreshCw className="mr-1.5 size-3.5" />
                  {t("regenerateCanary")}
                </Button>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-base">
                {t("decoyCatalogTitle", { count: decoys?.decoys.length ?? 0 })}
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("colPath")}</TableHead>
                      <TableHead>{t("colMatch")}</TableHead>
                      <TableHead>{t("colKind")}</TableHead>
                      <TableHead>{t("colDesc")}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {(decoys?.decoys ?? []).map((item) => (
                      <TableRow key={`${item.kind}:${item.path}`}>
                        <TableCell className="font-mono text-xs">{item.path}</TableCell>
                        <TableCell className="text-xs">
                          <Badge variant="outline">{item.prefix ? t("matchPrefix") : t("matchExact")}</Badge>
                        </TableCell>
                        <TableCell className="font-mono text-xs">{item.kind}</TableCell>
                        <TableCell className="text-muted-foreground text-xs">{item.description}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* TAB 3: Automatic PQ Evidence Preservation */}
        <TabsContent value="evidence" className="mt-4">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">{t("evidenceTitle", { count: evidence?.count ?? 0 })}</CardTitle>
              <CardDescription className="text-xs">{t("evidenceDesc")}</CardDescription>
            </CardHeader>
            <CardContent>
              {!evidence || evidence.records.length === 0 ? (
                <p className="text-muted-foreground text-sm">{t("evidenceEmpty")}</p>
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t("colTime")}</TableHead>
                        <TableHead>{t("colTrigger")}</TableHead>
                        <TableHead>{t("colTarget")}</TableHead>
                        <TableHead>{t("colFile")}</TableHead>
                        <TableHead>{t("colProtection")}</TableHead>
                        <TableHead>{t("colHash")}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {evidence.records.map((rec) => (
                        <TableRow key={rec.filename}>
                          <TableCell className="font-mono text-xs">{fmtDateTime(rec.timestamp)}</TableCell>
                          <TableCell>
                            <Badge className={postureBadgeClass(rec.trigger)}>{rec.trigger}</Badge>
                          </TableCell>
                          <TableCell className="font-mono text-xs">
                            {rec.scope}
                            {rec.target ? `:${rec.target}` : ""}
                          </TableCell>
                          <TableCell className="font-mono text-xs">
                            {rec.filename} ({fmtBytes(rec.size_bytes)})
                          </TableCell>
                          <TableCell className="text-xs">
                            {rec.encrypted ? (
                              <Badge className="bg-emerald-600 text-white">
                                {rec.pq_suite || t("pqBadgeEncrypted")}
                              </Badge>
                            ) : (
                              <Badge variant="outline">{t("pqBadgePlain")}</Badge>
                            )}
                          </TableCell>
                          <TableCell>
                            <Button
                              type="button"
                              variant="ghost"
                              size="sm"
                              className="h-7 px-2 font-mono text-xs"
                              title={t("copyHash")}
                              onClick={() => void handleCopy(rec.sha256, t("copiedHash"))}
                            >
                              {rec.sha256.slice(0, 14)}…
                              <Copy className="ml-1 size-3" />
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* TAB 4: Hash-Chained Audit Ledger */}
        <TabsContent value="ledger" className="mt-4">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">{t("ledgerTitle", { count: eventsNewest.length })}</CardTitle>
            </CardHeader>
            <CardContent>
              {eventsNewest.length === 0 ? (
                <p className="text-muted-foreground text-sm">{t("ledgerEmpty")}</p>
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t("colSeq")}</TableHead>
                        <TableHead>{t("colTime")}</TableHead>
                        <TableHead>{t("colLevel")}</TableHead>
                        <TableHead>{t("colAction")}</TableHead>
                        <TableHead>{t("colTarget")}</TableHead>
                        <TableHead>{t("colActor")}</TableHead>
                        <TableHead>{t("colReason")}</TableHead>
                        <TableHead>{t("colHash")}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {eventsNewest.map((ev) => (
                        <TableRow key={ev.seq}>
                          <TableCell className="font-mono text-xs">{ev.seq}</TableCell>
                          <TableCell className="font-mono text-xs">{fmtDateTime(ev.time)}</TableCell>
                          <TableCell>
                            <Badge className={postureBadgeClass(ev.level_tag)}>{ev.level_tag}</Badge>
                          </TableCell>
                          <TableCell className="font-mono text-xs">{ev.action}</TableCell>
                          <TableCell className="font-mono text-xs">
                            {ev.scope}
                            {ev.target ? `:${ev.target}` : ""}
                          </TableCell>
                          <TableCell className="text-xs">{ev.actor}</TableCell>
                          <TableCell className="max-w-xs truncate text-xs" title={ev.reason}>
                            {ev.reason || "—"}
                          </TableCell>
                          <TableCell className="text-muted-foreground font-mono text-xs">
                            {ev.hash.slice(0, 12)}…
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
