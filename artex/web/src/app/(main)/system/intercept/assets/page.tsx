"use client";

import * as React from "react";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BanIcon, PencilIcon, PlusIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { confirmDelete } from "@/components/autoar-confirm-delete";
import { ReadErrorNotice } from "@/components/read-error-notice";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { useCurrentUser } from "@/hooks/use-current-user";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { refreshQueries } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import { useReadState } from "@/lib/query/use-fresh-read";
import { isAdmin } from "@/lib/roles";
import type { AssetInterceptKind, AssetInterceptRule } from "@/lib/types";

import {
  assetInterceptPageReducer,
  initialAssetInterceptPageState,
  type RuleForm,
} from "./_state/asset-intercept-page.reducer";

// ---- kind metadata ----

const KIND_OPTIONS: { value: AssetInterceptKind; label: string; group: string; placeholder: string }[] = [
  { value: "exact_domain", label: t("Domain (exact)"), group: "Exact match", placeholder: "example.gov.cn" },
  { value: "exact_ip", label: t("IP (exact)"), group: "Exact match", placeholder: "203.0.113.10" },
  { value: "exact_url", label: t("URL (exact)"), group: "Exact match", placeholder: "https://example.gov.cn/login" },
  { value: "domain_suffix", label: t("Domain (suffix)"), group: "Exact match", placeholder: "example.gov.cn" },
  { value: "fuzzy_domain", label: t("Domain (fuzzy)"), group: "Fuzzy match", placeholder: ".gov.cn" },
  { value: "fuzzy_ip", label: t("IP (fuzzy)"), group: "Fuzzy match", placeholder: "203.0.113." },
  { value: "fuzzy_url", label: t("URL (fuzzy)"), group: "Fuzzy match", placeholder: "/admin" },
  { value: "cidr", label: t("CIDR network"), group: "CIDR", placeholder: "192.168.0.0/16" },
];

const KIND_LABEL: Record<AssetInterceptKind, string> = Object.fromEntries(
  KIND_OPTIONS.map((o) => [o.value, o.label]),
) as Record<AssetInterceptKind, string>;

const KIND_GROUPS = ["Exact match", "Fuzzy match", "CIDR"];

function KindBadge({ kind }: { kind: AssetInterceptKind }) {
  const fuzzy = kind.startsWith("fuzzy_");
  const cidr = kind === "cidr";
  return (
    <Badge
      variant="outline"
      className={
        cidr
          ? "border-sky-400 text-sky-600"
          : fuzzy
            ? "border-amber-400 text-amber-600"
            : "border-emerald-400 text-emerald-600"
      }
    >
      {KIND_LABEL[kind]}
    </Badge>
  );
}

function Field({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <div className="space-y-1.5">
      <Label className="text-xs font-medium text-muted-foreground uppercase tracking-wide">{label}</Label>
      {children}
      {hint && <p className="text-[11px] text-muted-foreground">{hint}</p>}
    </div>
  );
}

// Light frontend validation (matching the backend: only exact_ip / cidr get format checks, the rest is left to the backend).
function frontValidate(form: RuleForm): string | null {
  const p = form.pattern.trim();
  if (!p) return t("Match content cannot be empty");
  if (form.kind === "cidr" && !/^[0-9a-fA-F:.]+\/\d{1,3}$/.test(p)) {
    return t("Invalid CIDR format, e.g. 192.168.0.0/16");
  }
  return null;
}

// ---- page ----

export default function AssetInterceptPage() {
  const admin = isAdmin(useCurrentUser().role);
  const [state, dispatch] = React.useReducer(assetInterceptPageReducer, initialAssetInterceptPageState);
  const { open, editing, form } = state.editor;

  const queryClient = useQueryClient();
  const rulesQuery = useQuery({
    queryKey: queryKeys.assetInterceptRules(),
    queryFn: () => api.assetInterceptRules(),
  });
  const rules = rulesQuery.data ?? [];
  const loading = rulesQuery.isPending;
  const rulesRead = useReadState(queryKeys.assetInterceptRules());
  const rulesFresh = rulesRead.fresh;
  const reload = () => void refreshQueries(queryClient, { queryKey: queryKeys.assetInterceptRules() });

  const save = useMutation({
    mutationFn: async ({ id, payload }: { id: number | null; payload: RuleForm }) => {
      if (id !== null) await api.updateAssetInterceptRule(id, payload);
      else await api.createAssetInterceptRule(payload);
    },
    onSuccess: (_, { id }) => {
      toast.success(id !== null ? t("Rule updated") : t("Rule created"));
      if (id === null) draft.current = null;
      dispatch({ type: "editorOpenChanged", open: false });
      reload();
    },
    onError: (e) => toast.error(e.message),
  });
  const saving = save.isPending;

  const draft = React.useRef<RuleForm | null>(null);
  React.useEffect(() => {
    if (open && !editing) draft.current = form;
  }, [open, editing, form]);

  function openNew() {
    dispatch({ type: "newRuleOpened" });
    if (draft.current) dispatch({ type: "formFieldChanged", patch: draft.current });
  }

  function handleSave() {
    if (editing && !rulesFresh) return;
    const err = frontValidate(form);
    if (err) {
      toast.error(err);
      return;
    }
    save.mutate({ id: editing?.id ?? null, payload: { ...form, pattern: form.pattern.trim() } });
  }

  async function handleDelete(rule: AssetInterceptRule) {
    if (!rulesRead.seen) return;
    if (!(await confirmDelete(rule.pattern))) return;
    try {
      await api.deleteAssetInterceptRule(rule.id);
      toast.success(t("Rule deleted"));
      reload();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleToggle(rule: AssetInterceptRule) {
    try {
      await api.toggleAssetInterceptRule(rule.id, !rule.enabled);
      reload();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  const placeholder = KIND_OPTIONS.find((o) => o.value === form.kind)?.placeholder ?? "";

  return (
    <div className="flex flex-1 flex-col gap-5 p-6">
      {/* header */}
      <div className="flex items-center gap-2.5">
        <BanIcon className="h-5 w-5 shrink-0" />
        <div>
          <h1 className="text-lg font-semibold leading-tight">{t("Asset interception")}</h1>
          <p className="text-sm text-muted-foreground mt-0.5">
            {t(
              "Global asset blocklist: matching domains / IPs / URLs / networks are intercepted; no operations run against them",
            )}
          </p>
        </div>
      </div>

      <div className="flex items-center justify-between gap-3">
        <p className="text-xs text-muted-foreground">
          {t(
            "Supports exact and fuzzy matching for domains / IPs / URLs, plus CIDR networks; ships with built-in fuzzy blocks for government (.gov / .gov.cn) and education (.edu / .edu.cn) sites",
          )}
          <br />
          {t("An AutoAi run whose own scope names such a host may test it.")}
        </p>
        {admin && (
          <Button onClick={openNew} size="sm" className="shrink-0">
            <PlusIcon className="h-4 w-4" />
            {t("Create rule")}
          </Button>
        )}
      </div>

      <Card>
        <CardContent className="p-0">
          {!rulesRead.seen && rulesQuery.isError ? (
            <div className="p-6">
              <ReadErrorNotice error={rulesQuery.error} onRetry={reload} />
            </div>
          ) : loading ? (
            <p className="p-6 text-sm text-muted-foreground">{t("Loading…")}</p>
          ) : rules.length === 0 ? (
            <div className="flex flex-col items-center justify-center gap-2 py-16 text-center">
              <BanIcon className="h-8 w-8 text-muted-foreground/40" />
              <p className="text-sm text-muted-foreground">{t("No asset interception rules yet")}</p>
              {admin && (
                <Button size="sm" variant="outline" onClick={openNew}>
                  <PlusIcon className="h-4 w-4" />
                  {t("Create the first rule")}
                </Button>
              )}
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead className="w-[130px]">{t("Type")}</TableHead>
                  <TableHead>{t("Match content")}</TableHead>
                  <TableHead>{t("Note")}</TableHead>
                  <TableHead className="w-[64px] text-center">{t("Enabled")}</TableHead>
                  {admin && <TableHead className="w-[80px]" />}
                </TableRow>
              </TableHeader>
              <TableBody>
                {rules.map((rule) => (
                  <TableRow key={rule.id} className={!rule.enabled ? "opacity-40" : ""}>
                    <TableCell>
                      <KindBadge kind={rule.kind} />
                    </TableCell>
                    <TableCell className="max-w-[280px]">
                      <code className="block truncate rounded bg-muted px-1.5 py-0.5 text-xs font-mono">
                        {rule.pattern}
                      </code>
                    </TableCell>
                    <TableCell className="text-sm text-muted-foreground">
                      <div className="flex items-center gap-1.5">
                        {rule.builtin && (
                          <Badge variant="secondary" className="shrink-0 px-1 py-0 text-[10px]">
                            {t("Built-in")}
                          </Badge>
                        )}
                        <span className="truncate">{rule.note}</span>
                      </div>
                    </TableCell>
                    <TableCell className="text-center">
                      <Switch checked={rule.enabled} disabled={!admin} onCheckedChange={() => handleToggle(rule)} />
                    </TableCell>
                    {admin && (
                      <TableCell>
                        <div className="flex items-center justify-end gap-0.5">
                          <Button
                            size="icon"
                            variant="ghost"
                            className="h-7 w-7"
                            aria-label={t("Edit")}
                            title={t("Edit")}
                            onClick={() => dispatch({ type: "editRuleOpened", rule })}
                            disabled={!rulesFresh}
                          >
                            <PencilIcon className="h-3.5 w-3.5" />
                          </Button>
                          <Button
                            size="icon"
                            variant="ghost"
                            className="h-7 w-7 text-destructive hover:text-destructive"
                            aria-label={t("Delete")}
                            title={t("Delete")}
                            disabled={!rulesRead.seen}
                            onClick={() => handleDelete(rule)}
                          >
                            <Trash2Icon className="h-3.5 w-3.5" />
                          </Button>
                        </div>
                      </TableCell>
                    )}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {/* editor sheet */}
      <Sheet open={open} onOpenChange={(next) => dispatch({ type: "editorOpenChanged", open: next })}>
        <SheetContent side="right" className="flex flex-col gap-0 p-0 sm:max-w-md">
          <SheetHeader className="border-b px-6 py-4">
            <SheetTitle>{editing ? t("Edit asset interception rule") : t("Create asset interception rule")}</SheetTitle>
            <SheetDescription className="text-xs">
              {t("Target assets matching this rule are intercepted globally")}
            </SheetDescription>
          </SheetHeader>

          <div className="flex-1 min-h-0 overflow-y-auto px-6 py-5 space-y-5">
            <Field label={t("Match type")}>
              <Select
                value={form.kind}
                onValueChange={(v) => dispatch({ type: "formFieldChanged", patch: { kind: v as AssetInterceptKind } })}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {KIND_GROUPS.map((g) => (
                    <React.Fragment key={g}>
                      <div className="px-2 py-1 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                        {t(g)}
                      </div>
                      {KIND_OPTIONS.filter((o) => o.group === g).map((o) => (
                        <SelectItem key={o.value} value={o.value}>
                          {o.label}
                        </SelectItem>
                      ))}
                    </React.Fragment>
                  ))}
                </SelectContent>
              </Select>
            </Field>

            <Field
              label={t("Match content")}
              hint={
                form.kind === "cidr"
                  ? t("CIDR network, e.g. 192.168.0.0/16")
                  : form.kind.startsWith("fuzzy_")
                    ? t("Fuzzy match: hits when the target contains this content")
                    : t("Exact match: the target must equal this content exactly")
              }
            >
              <Input
                placeholder={placeholder}
                value={form.pattern}
                onChange={(e) => dispatch({ type: "formFieldChanged", patch: { pattern: e.target.value } })}
              />
            </Field>

            <Field label={t("Note (optional)")}>
              <Textarea
                placeholder={t("Describe what this rule is for")}
                value={form.note}
                onChange={(e) => dispatch({ type: "formFieldChanged", patch: { note: e.target.value } })}
                rows={2}
                className="resize-none"
              />
            </Field>

            <Separator />

            <div className="flex items-center gap-3">
              <Switch
                id="asset-rule-enabled"
                checked={form.enabled}
                onCheckedChange={(v) => dispatch({ type: "formFieldChanged", patch: { enabled: v } })}
              />
              <Label htmlFor="asset-rule-enabled" className="cursor-pointer">
                {t("Enable this rule")}
              </Label>
            </div>
          </div>

          <SheetFooter className="border-t px-6 py-4 flex-row justify-end gap-2">
            <Button
              variant="outline"
              onClick={() => {
                if (!editing) draft.current = null;
                dispatch({ type: "editorOpenChanged", open: false });
              }}
            >
              {t("Cancel")}
            </Button>
            <Button onClick={handleSave} disabled={saving || (editing !== null && !rulesFresh)}>
              {saving ? t("Saving…") : t("Save")}
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>
    </div>
  );
}
