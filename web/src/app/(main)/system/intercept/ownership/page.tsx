"use client";

import * as React from "react";

import { BadgeCheckIcon, PlusIcon, RefreshCwIcon, Trash2Icon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { TargetOwnership } from "@/lib/types";

// The server decides; this only mirrors its 90-day validity (db.OwnershipValidity) for display.
const VALIDITY_MS = 90 * 24 * 60 * 60 * 1000;

type Status = { key: "verified" | "expired" | "unverified"; until?: Date };

function statusOf(o: TargetOwnership, now: number): Status {
  if (!o.verified_at) return { key: "unverified" };
  const until = new Date(new Date(o.verified_at).getTime() + VALIDITY_MS);
  return until.getTime() > now ? { key: "verified", until } : { key: "expired", until };
}

const STATUS_TONE: Record<Status["key"], string> = {
  verified: "border-emerald-400 text-emerald-600",
  expired: "border-amber-400 text-amber-600",
  unverified: "border-muted-foreground/40 text-muted-foreground",
};

function StatusBadge({ status, label }: { status: Status; label: string }) {
  return (
    <Badge variant="outline" className={STATUS_TONE[status.key]}>
      {label}
    </Badge>
  );
}

// What the owner must publish, with a copy button for each value.
function Challenge({ o }: { o: TargetOwnership }) {
  const t = useTranslations("targetOwnershipPage");
  const rows: [string, string][] =
    o.method === "dns"
      ? [
          [t("challenge.dnsName"), o.challenge.dns_name ?? ""],
          [t("challenge.dnsValue"), o.challenge.dns_value ?? ""],
        ]
      : [
          [t("challenge.url"), o.challenge.url ?? ""],
          [t("challenge.body"), o.token],
        ];
  return (
    <div className="space-y-1">
      {rows.map(([label, value]) => (
        <div key={label} className="flex items-center gap-1.5">
          <span className="w-24 shrink-0 text-[11px] text-muted-foreground">{label}</span>
          <code className="min-w-0 flex-1 truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs" title={value}>
            {value}
          </code>
          <CopyButton text={value} variant="ghost" className="h-6 shrink-0 px-1.5" />
        </div>
      ))}
    </div>
  );
}

type Form = { kind: TargetOwnership["kind"]; value: string; method: TargetOwnership["method"] };

const defaultForm = (): Form => ({ kind: "domain", value: "", method: "dns" });

export default function TargetOwnershipPage() {
  const t = useTranslations("targetOwnershipPage");
  const [items, setItems] = React.useState<TargetOwnership[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [open, setOpen] = React.useState(false);
  const [form, setForm] = React.useState<Form>(defaultForm());
  const [busy, setBusy] = React.useState<number | "create" | null>(null);

  const load = React.useCallback(async () => {
    try {
      setItems(await api.targetOwnerships());
    } catch {
      toast.error(t("toast.loadFailed"));
    } finally {
      setLoading(false);
    }
  }, [t]);

  React.useEffect(() => {
    void load();
  }, [load]);

  function setKind(kind: Form["kind"]) {
    // An IP can only be proven by a file on its web server.
    setForm((f) => ({ ...f, kind, method: kind === "ip" ? "http" : f.method }));
  }

  async function handleCreate() {
    if (!form.value.trim()) {
      toast.error(t("toast.valueRequired"));
      return;
    }
    setBusy("create");
    try {
      await api.createTargetOwnership({ ...form, value: form.value.trim() });
      toast.success(t("toast.created"));
      setOpen(false);
      setForm(defaultForm());
      void load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  async function handleVerify(o: TargetOwnership) {
    setBusy(o.id);
    try {
      await api.verifyTargetOwnership(o.id);
      toast.success(t("toast.verified", { value: o.value }));
    } catch {
      toast.error(t("toast.verifyFailed", { value: o.value }));
    } finally {
      setBusy(null);
      void load(); // the server records the outcome either way
    }
  }

  async function handleDelete(o: TargetOwnership) {
    if (!window.confirm(t("deleteConfirm", { value: o.value }))) return;
    try {
      await api.deleteTargetOwnership(o.id);
      toast.success(t("toast.deleted"));
      void load();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  const now = Date.now();

  return (
    <div className="flex flex-1 flex-col gap-5 p-6">
      <div className="flex items-center gap-2.5">
        <BadgeCheckIcon className="h-5 w-5 shrink-0" />
        <div>
          <h1 className="font-semibold text-lg leading-tight">{t("title")}</h1>
          <p className="mt-0.5 text-muted-foreground text-sm">{t("subtitle")}</p>
        </div>
      </div>

      <div className="flex items-center justify-between gap-3">
        <p className="text-muted-foreground text-xs">{t("intro")}</p>
        <Button onClick={() => setOpen(true)} size="sm" className="shrink-0">
          <PlusIcon className="h-4 w-4" />
          {t("add")}
        </Button>
      </div>

      <Card>
        <CardContent className="p-0">
          {loading ? <p className="p-6 text-muted-foreground text-sm">{t("loading")}</p> : null}
          {!loading && items.length === 0 ? (
            <div className="flex flex-col items-center justify-center gap-2 py-16 text-center">
              <BadgeCheckIcon className="h-8 w-8 text-muted-foreground/40" />
              <p className="text-muted-foreground text-sm">{t("empty")}</p>
            </div>
          ) : null}
          {!loading && items.length > 0 ? (
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead>{t("colTarget")}</TableHead>
                  <TableHead className="w-[240px]">{t("colStatus")}</TableHead>
                  <TableHead>{t("colChallenge")}</TableHead>
                  <TableHead className="w-[150px]" />
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((o) => {
                  const status = statusOf(o, now);
                  return (
                    <TableRow key={o.id}>
                      <TableCell className="align-top">
                        <code className="font-mono text-sm">{o.value}</code>
                        <p className="mt-1 text-[11px] text-muted-foreground">
                          {t(`method.${o.method}`)}
                          {o.method === "dns" ? ` · ${t("coversSubdomains")}` : ` · ${t("coversHostOnly")}`}
                        </p>
                      </TableCell>
                      <TableCell className="w-[240px] max-w-[240px] whitespace-normal align-top">
                        <StatusBadge
                          status={status}
                          label={t(`status.${status.key}`, { until: status.until?.toLocaleDateString() ?? "" })}
                        />
                        {o.last_error && status.key !== "verified" ? (
                          <p className="mt-1 break-all text-[11px] text-destructive">{o.last_error}</p>
                        ) : null}
                      </TableCell>
                      <TableCell className="max-w-[420px] whitespace-normal align-top">
                        <Challenge o={o} />
                      </TableCell>
                      <TableCell className="align-top">
                        <div className="flex items-center justify-end gap-1">
                          <Button size="sm" variant="outline" disabled={busy === o.id} onClick={() => handleVerify(o)}>
                            <RefreshCwIcon className={`h-3.5 w-3.5 ${busy === o.id ? "animate-spin" : ""}`} />
                            {t("verify")}
                          </Button>
                          <Button
                            size="icon"
                            variant="ghost"
                            className="h-7 w-7 text-destructive hover:text-destructive"
                            aria-label={t("delete")}
                            onClick={() => handleDelete(o)}
                          >
                            <Trash2Icon className="h-3.5 w-3.5" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          ) : null}
        </CardContent>
      </Card>

      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent side="right" className="flex flex-col gap-0 p-0 sm:max-w-md">
          <SheetHeader className="border-b px-6 py-4">
            <SheetTitle>{t("editor.title")}</SheetTitle>
            <SheetDescription className="text-xs">{t("editor.desc")}</SheetDescription>
          </SheetHeader>
          <div className="min-h-0 flex-1 space-y-5 overflow-y-auto px-6 py-5">
            <div className="space-y-1.5">
              <Label htmlFor="ownership-kind">{t("editor.kind")}</Label>
              <Select value={form.kind} onValueChange={(v) => setKind(v as Form["kind"])}>
                <SelectTrigger id="ownership-kind">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="domain">{t("kind.domain")}</SelectItem>
                  <SelectItem value="ip">{t("kind.ip")}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="ownership-value">{t("editor.value")}</Label>
              <Input
                id="ownership-value"
                placeholder={form.kind === "ip" ? "203.0.113.10" : "example.com"}
                value={form.value}
                onChange={(e) => setForm((f) => ({ ...f, value: e.target.value }))}
              />
              <p className="text-[11px] text-muted-foreground">{t("editor.valueHint")}</p>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="ownership-method">{t("editor.method")}</Label>
              <Select
                value={form.method}
                disabled={form.kind === "ip"}
                onValueChange={(v) => setForm((f) => ({ ...f, method: v as Form["method"] }))}
              >
                <SelectTrigger id="ownership-method">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="dns">{t("method.dns")}</SelectItem>
                  <SelectItem value="http">{t("method.http")}</SelectItem>
                </SelectContent>
              </Select>
              <p className="text-[11px] text-muted-foreground">
                {form.method === "dns" ? t("editor.hintDns") : t("editor.hintHttp")}
              </p>
            </div>
          </div>
          <SheetFooter className="flex-row justify-end gap-2 border-t px-6 py-4">
            <Button variant="outline" onClick={() => setOpen(false)}>
              {t("editor.cancel")}
            </Button>
            <Button onClick={handleCreate} disabled={busy === "create"}>
              {busy === "create" ? t("editor.creating") : t("editor.create")}
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>
    </div>
  );
}
