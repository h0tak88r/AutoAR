"use client";

import * as React from "react";

import { useIsMutating, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { NetworkIcon, PlusIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import { queryKeys } from "@/lib/query/keys";
import type { ProxyCheckResult, ProxyPoolEntry, Settings } from "@/lib/types";

import {
  canActivate,
  canDisableOrDelete,
  editPatch,
  failedApplySteps,
  holdsMask,
  isMasked,
  lastCheck,
  reapplyStillCurrent,
} from "./_state/proxy-pool";
import {
  beginProxyWrite,
  globalProxyMutationKey,
  proxyRefreshTimeoutMs,
  proxyRoute,
  refreshProxyViews,
  retryProxyViews,
  useProxyRoute,
  withActiveFromSettings,
  withDeadline,
} from "./_state/proxy-views";

const stepLabels = {
  recorder: t("recording proxy upstream"),
  browser_sync: t("browser MCP proxy"),
  agents: t("agent rebuild"),
} as const;

const handshakeLabels = {
  tcp: t("TCP connect (credentials not verified)"),
  tls: t("TLS handshake (credentials not verified)"),
  socks5: t("SOCKS5 greeting"),
  socks5_auth: t("SOCKS5 login"),
} as const;

const errMsg = (e: unknown) => (e instanceof Error ? e.message : String(e));

function checkToast(label: string, c: ProxyCheckResult) {
  const opts = c.note ? { description: c.note } : undefined;
  if (!c.ok) {
    toast.error(t("Check of {label} failed: {error}", { label, error: c.error ?? t("unknown error") }), opts);
  } else if (c.egress_ip) {
    toast.success(
      t("Check of {label} passed · {latency} ms · egress IP {ip}", { label, latency: c.latency_ms, ip: c.egress_ip }),
      opts,
    );
  } else {
    const handshake = c.handshake ? handshakeLabels[c.handshake] : "";
    toast.success(
      t("Check of {label} passed · {latency} ms · {handshake}", { label, latency: c.latency_ms, handshake }),
      opts,
    );
  }
}

// Reports how a change of the global proxy was applied: saving is all or
// nothing, the steps after it are best effort.
function appliedToast(e: ProxyPoolEntry) {
  const failed = failedApplySteps(e.applied);
  if (!failed.length) {
    toast.success(t("{label} is now the global proxy", { label: e.label }));
    return;
  }
  toast.warning(
    t("{label} is saved as the global proxy, but these steps failed: {steps}", {
      label: e.label,
      steps: failed.map((s) => stepLabels[s]).join(", "),
    }),
    { duration: 15000 },
  );
}

type EntryForm = { label: string; address: string };
type Editing = { entry: ProxyPoolEntry | null; form: EntryForm } | null;

/**
 * ProxyPoolCard manages the proxy pool (#545): stored candidates for the
 * global proxy, activated one at a time. Which entry is active is read from
 * the cached settings (global_proxy_pool_entry), the same value the Global
 * proxy card shows, so the two cards can't disagree. Every write here and the
 * manual save in the Global proxy card share one mutation key, so only one
 * runs at a time, and each ends by reading the settings and the list again.
 * When those reads fail, which entry is active is unknown: no row is shown as
 * active, and the actions that depend on it are paused until Refresh succeeds.
 */
export function ProxyPoolCard() {
  const queryClient = useQueryClient();
  // Bounded like the refresh, so a hung first read ends as an error and
  // Refresh is usable again.
  const pool = useQuery({
    queryKey: queryKeys.proxyPool(),
    queryFn: () => withDeadline((signal) => api.proxyPool(signal), proxyRefreshTimeoutMs),
  });
  const settings = useQuery({ queryKey: queryKeys.settings(), queryFn: api.settings }).data;
  const checkURLSet = !!settings?.proxy_check_url_set;
  const routeKnown = useProxyRoute() === "known";
  // Shown once both are known: the active badge depends on the settings, and
  // none is shown while the route is unknown.
  const entries =
    pool.data && settings
      ? routeKnown
        ? withActiveFromSettings(pool.data, settings)
        : pool.data.map((e) => (e.active ? { ...e, active: false } : e))
      : null;
  const loading = pool.isFetching;
  const loadError = pool.isError ? errMsg(pool.error) : "";
  const mutating = useIsMutating({ mutationKey: globalProxyMutationKey }) > 0;
  const [editing, setEditing] = React.useState<Editing>(null);
  const [deleting, setDeleting] = React.useState<ProxyPoolEntry | null>(null);
  const [checkURL, setCheckURL] = React.useState("");

  const refresh = () => retryProxyViews(queryClient);

  // A write: one at a time across both cards. The mutation stays pending until
  // the settings and the list have been read again, so the next write starts
  // from the fresh state.
  const writes = useMutation({
    mutationKey: globalProxyMutationKey,
    mutationFn: (run: () => Promise<void>) => run(),
    onMutate: () => beginProxyWrite(queryClient),
    onSettled: () => refreshProxyViews(queryClient),
  });
  const mutate = (run: () => Promise<void>, onError: (e: Error) => void = (e) => toast.error(errMsg(e))) => {
    // isMutating is synchronous, so a double click can't start two writes.
    if (queryClient.isMutating({ mutationKey: globalProxyMutationKey }) > 0) return;
    writes.mutate(run, { onError });
  };
  // A write that depends on which entry is active: refused while that is
  // unknown. Read from the cache, so a dialog opened before can't get past it.
  const mutateOnRoute: typeof mutate = (run, onError) => {
    if (proxyRoute(queryClient) !== "known") {
      toast.error(t("Which proxy pool entry is active is unknown. Press Refresh first."));
      return;
    }
    mutate(run, onError);
  };

  // The entry as last listed, with active from the settings: a dialog may have
  // been opened on an older copy.
  const current = (id: number) => {
    const list = queryClient.getQueryData<ProxyPoolEntry[]>(queryKeys.proxyPool());
    const s = queryClient.getQueryData<Settings>(queryKeys.settings());
    return (list && s ? withActiveFromSettings(list, s) : list)?.find((x) => x.id === id);
  };

  const activate = (e: ProxyPoolEntry) =>
    mutateOnRoute(async () => {
      // Reapply retries the current route: read the settings fresh, under
      // the write lock, and send nothing if another session switched away
      // meanwhile. The refresh after this write then shows the new route.
      if (
        e.active &&
        !reapplyStillCurrent(e.id, await withDeadline((signal) => api.settingsFresh(signal), proxyRefreshTimeoutMs))
      ) {
        toast.error(
          t("{label} is no longer the active entry, so nothing was changed. Activate it if you want to switch to it.", {
            label: e.label,
          }),
        );
        return;
      }
      appliedToast(await api.proxyPoolActivate(e.id));
    });

  const check = (e: ProxyPoolEntry) =>
    mutate(async () => {
      const out = await api.proxyPoolCheck(e.id);
      if (out.check) checkToast(out.label, out.check);
    });

  const setEnabled = (e: ProxyPoolEntry, enabled: boolean) =>
    mutateOnRoute(async () => {
      await api.proxyPoolUpdate(e.id, { enabled });
    });

  const remove = (id: number) =>
    mutateOnRoute(async () => {
      const e = current(id);
      if (!e) return; // already gone
      await api.proxyPoolDelete(e.id);
      toast.success(t("Deleted {label}", { label: e.label }));
    });

  // On failure the dialog stays open with the draft, and the list is re-read.
  const saveEdit = () => {
    if (!editing) return;
    const { entry, form } = editing;
    const base = entry && current(entry.id);
    if (entry && !base) {
      toast.error(t("This entry no longer exists."));
      setEditing(null);
      return;
    }
    // A pasted masked value would be dropped (or kept in the address): refuse it.
    if (holdsMask(form.address)) {
      toast.error(t("That is the placeholder for a hidden saved value, not a proxy address."));
      return;
    }
    // Compared with the entry as the dialog showed it: a field the operator did
    // not touch is not sent, so it cannot undo a change made elsewhere.
    const body = entry ? editPatch(entry, form) : null;
    if (base && !body) {
      setEditing(null);
      return;
    }
    // Adding doesn't touch the route; editing an entry may (the active one's
    // address becomes the global proxy).
    (base ? mutateOnRoute : mutate)(
      async () => {
        const out = base
          ? await api.proxyPoolUpdate(base.id, body ?? {})
          : await api.proxyPoolCreate({ label: form.label.trim(), address: form.address.trim() });
        setEditing(null);
        if (out.applied) appliedToast(out);
        else toast.success(base ? t("Saved {label}", { label: out.label }) : t("Added {label}", { label: out.label }));
      },
      (e) => toast.error(t("Save failed: {error}", { error: errMsg(e) })),
    );
  };

  const saveCheckURL = (value: string) => {
    if (isMasked(value)) {
      toast.error(t("Type the new URL: the stored one is never shown."));
      return;
    }
    // Shares the write lock, so no check starts while the URL is changing.
    mutate(
      async () => {
        await api.setSettings({ proxy_check_url: value });
        setCheckURL("");
        toast.success(value ? t("Saved the echo URL") : t("Cleared the echo URL (checks test reachability only)"));
      },
      (e) => toast.error(t("Save failed: {error}", { error: errMsg(e) })),
    );
  };

  const form = editing?.form;
  const setForm = (patch: Partial<EntryForm>) => setEditing((ed) => ed && { ...ed, form: { ...ed.form, ...patch } });
  const formValid = !!form?.label.trim() && (!!editing?.entry || (!!form?.address.trim() && !isMasked(form.address)));

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <NetworkIcon className="size-4" />
          {t("Proxy pool")}
        </CardTitle>
        <CardDescription>
          {t(
            "Stored candidates for the global proxy. Activating an entry makes its address the global proxy, so the pool covers exactly the traffic the global proxy covers, and nothing more. Saving the global proxy by hand deactivates the pool.",
          )}
          <br />
          {t(
            "Switching drains: connections and tunnels already open keep the proxy they started with. With traffic capture off, a running browser takes the new proxy only when it restarts, and it gets the address without the username and password: an entry that needs them can pass Check and still leave the browser unable to connect. With capture on, the recording proxy signs in upstream for it. Addresses are write-only and never shown after saving.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex items-center justify-between gap-4">
          <span className="font-medium text-sm">{t("Entries")}</span>
          <div className="flex gap-2">
            <Button variant="outline" size="sm" onClick={() => void refresh()} disabled={loading || mutating}>
              <RefreshCwIcon data-icon="inline-start" className={loading ? "animate-spin" : undefined} />
              {t("Refresh")}
            </Button>
            <Button
              size="sm"
              onClick={() => setEditing({ entry: null, form: { label: "", address: "" } })}
              // Adding needs neither the list nor the route.
              disabled={mutating}
            >
              <PlusIcon data-icon="inline-start" />
              {t("Add")}
            </Button>
          </div>
        </div>
        {loadError && (
          <p className="text-destructive text-xs" role="alert">
            {t("Failed to load the proxy pool: {error}", { error: loadError })}
          </p>
        )}
        {!routeKnown && (
          <p className="text-destructive text-xs" role="alert">
            {t(
              "Which entry is active is unknown: the proxy state could not be read again after the last change. Activate, enable, edit and delete are paused until Refresh succeeds.",
            )}
          </p>
        )}
        {entries?.length ? (
          <ul aria-label={t("Proxy pool entries")} className="flex flex-col divide-y rounded-md border">
            {entries.map((e) => {
              const isBusy = mutating;
              const last = lastCheck(e);
              return (
                <li key={e.id} className="flex flex-col gap-2 p-3">
                  <div className="flex items-center justify-between gap-3">
                    <div className="flex min-w-0 items-center gap-2">
                      <span className="truncate font-medium text-sm" title={e.label}>
                        {e.label}
                      </span>
                      {e.active && <Badge>{t("Active")}</Badge>}
                    </div>
                    <Switch
                      aria-label={t("Enable {label}", { label: e.label })}
                      checked={e.enabled}
                      disabled={isBusy || !routeKnown || (e.enabled && !canDisableOrDelete(e))}
                      onCheckedChange={(v) => setEnabled(e, v)}
                    />
                  </div>
                  <p className="text-xs">
                    <span className="text-muted-foreground">{t("Last check")}: </span>
                    {last === "never" ? (
                      <span className="text-muted-foreground">{t("Never checked")}</span>
                    ) : (
                      <span className={last === "ok" ? undefined : "text-destructive"}>
                        {last === "ok" ? t("Passed") : t("Failed")} · {formatShortDateTime(e.last_check_at)}
                        {e.egress_ip && <span className="font-mono"> · {e.egress_ip}</span>}
                      </span>
                    )}
                  </p>
                  <div className="flex flex-wrap gap-1">
                    <Button variant="outline" size="sm" disabled={isBusy} onClick={() => check(e)}>
                      {t("Check")}
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={isBusy || !routeKnown || !canActivate(e)}
                      onClick={() => activate(e)}
                    >
                      {e.active ? t("Reapply") : t("Activate")}
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      disabled={isBusy || !routeKnown}
                      onClick={() => setEditing({ entry: e, form: { label: e.label, address: "" } })}
                    >
                      {t("Edit")}
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      disabled={isBusy || !routeKnown || !canDisableOrDelete(e)}
                      onClick={() => setDeleting(e)}
                    >
                      {t("Delete")}
                    </Button>
                  </div>
                </li>
              );
            })}
          </ul>
        ) : entries ? (
          <p className="text-muted-foreground text-sm">{t("No proxy pool entries yet.")}</p>
        ) : null}

        <div className="flex flex-col gap-2">
          <Label htmlFor="proxy-check-url" className="text-sm font-normal text-muted-foreground">
            {t("Echo URL for checks")}
          </Label>
          <p className="text-muted-foreground text-xs">
            {t(
              "Without an echo URL, a check tests reachability: TCP for http, TLS for https, the greeting and login for SOCKS5. With one, it fetches the URL through the proxy and records the exit IP when the response body is an IP address. No third-party host is built in.",
            )}
          </p>
          <div className="flex items-center gap-2">
            <Input
              id="proxy-check-url"
              type="password"
              autoComplete="off"
              placeholder={
                checkURLSet
                  ? t("Set (hidden) · type a new URL to replace it")
                  : t("https://echo.example/ip (empty = reachability only)")
              }
              value={checkURL}
              disabled={mutating}
              onChange={(e) => setCheckURL(e.target.value)}
            />
            {checkURLSet && (
              <Button type="button" variant="outline" disabled={mutating} onClick={() => saveCheckURL("")}>
                {t("Clear")}
              </Button>
            )}
            <Button type="button" disabled={mutating || !checkURL.trim()} onClick={() => saveCheckURL(checkURL.trim())}>
              {t("Save")}
            </Button>
          </div>
        </div>
      </CardContent>

      <Dialog open={!!editing} onOpenChange={(open) => !open && !mutating && setEditing(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{editing?.entry ? t("Edit proxy pool entry") : t("Add proxy pool entry")}</DialogTitle>
            <DialogDescription>
              {(editing?.entry && entries?.find((x) => x.id === editing.entry?.id))?.active
                ? t("This entry is active: a new address becomes the global proxy when you save.")
                : t("Adding or editing an entry does not change the global proxy until it is activated.")}
            </DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-3">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="proxy-pool-label">{t("Label")}</Label>
              <Input
                id="proxy-pool-label"
                autoComplete="off"
                maxLength={100}
                value={form?.label ?? ""}
                disabled={mutating}
                onChange={(e) => setForm({ label: e.target.value })}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="proxy-pool-address">{t("Proxy address")}</Label>
              <Input
                id="proxy-pool-address"
                type="password"
                autoComplete="off"
                placeholder={
                  editing?.entry
                    ? t("Leave blank to keep the stored address")
                    : t("socks5://user:pass@host:1080 or http://host:port")
                }
                value={form?.address ?? ""}
                disabled={mutating}
                onChange={(e) => setForm({ address: e.target.value })}
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" disabled={mutating} onClick={() => setEditing(null)}>
              {t("Cancel")}
            </Button>
            <Button disabled={mutating || !formValid || (!!editing?.entry && !routeKnown)} onClick={saveEdit}>
              {t("Save")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AlertDialog open={!!deleting} onOpenChange={(open) => !open && setDeleting(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("Delete {label}?", { label: deleting?.label ?? "" })}</AlertDialogTitle>
            <AlertDialogDescription>{t("This action cannot be undone.")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction disabled={!routeKnown} onClick={() => deleting && remove(deleting.id)}>
              {t("Delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}
