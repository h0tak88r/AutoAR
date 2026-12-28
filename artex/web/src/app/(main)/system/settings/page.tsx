"use client";

import * as React from "react";

import { useIsMutating, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CpuIcon,
  EraserIcon,
  FlaskConicalIcon,
  KeyboardIcon,
  RadioTowerIcon,
  SearchIcon,
  ShieldAlertIcon,
} from "lucide-react";
import { toast } from "sonner";

import { EngineCredit } from "@/components/engine-credit";
import { ReadErrorNotice } from "@/components/read-error-notice";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { CHAT_SEND_MODE_OPTIONS, type ChatSendMode, setChatSendMode, useChatSendMode } from "@/lib/chat-send-mode";
import { writeQueryData } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import { useReadState } from "@/lib/query/use-fresh-read";
import type { Settings } from "@/lib/types";

import { isMasked, maskedPlaceholder, typedOverMask } from "./_state/proxy-pool";
import {
  beginProxyWrite,
  globalProxyMutationKey,
  keepProxyFields,
  proxyReadAfterSave,
  refreshProxyViews,
  retryProxyViews,
  takeProxyFields,
  useProxyRoute,
} from "./_state/proxy-views";
import {
  initialSystemSettingsPageState,
  type SettingsInput,
  showSandboxGlobalProxyWarning,
  systemSettingsPageReducer,
} from "./_state/system-settings-page.reducer";
import { NoiseProfileCard } from "./noise-profile-card";
import { ProxyPoolCard } from "./proxy-pool-card";
import { SSRFVerificationCard } from "./ssrf-verification-card";

// Renders a translated string, turning <b>…</b> and <code>…</code> spans into elements, so a sentence with emphasis stays one key.
function rich(s: string): React.ReactNode[] {
  return s.split(/(<b>.*?<\/b>|<code>.*?<\/code>)/).map((part, i) => {
    const b = /^<b>(.*)<\/b>$/.exec(part);
    if (b) return <b key={i}>{b[1]}</b>;
    const c = /^<code>(.*)<\/code>$/.exec(part);
    if (c) return <code key={i}>{c[1]}</code>;
    return part;
  });
}

export default function SystemSettingsPage() {
  const [state, dispatch] = React.useReducer(systemSettingsPageReducer, initialSystemSettingsPageState);
  const {
    switches,
    webSearch: webSearchState,
    apiKeys,
    globalProxy: globalProxyInput,
    runtime,
    trafficRetention,
  } = state;
  const { trafficCapture, agentTrafficBinding, injectPlanner, injectWorker, noaCompaction } = switches;
  const { enabled: webSearch, backend, proxy: proxyInput } = webSearchState;
  const { set: braveKeySet, input: braveKeyInput } = apiKeys.brave;
  const { set: tavilyKeySet, input: tavilyKeyInput } = apiKeys.tavily;
  const { set: keenableKeySet, input: keenableKeyInput } = apiKeys.keenable;
  const { pythonInterpreter: pyInterp, workers } = runtime;
  // Pure frontend preference: bypasses /api/settings, reads and writes localStorage directly.
  const sendMode = useChatSendMode();

  const queryClient = useQueryClient();
  const settingsQuery = useQuery({ queryKey: queryKeys.settings(), queryFn: api.settings });
  const loaded = useReadState(queryKeys.settings()).seen;
  const reseed = React.useRef(true);
  React.useEffect(() => {
    const s = settingsQuery.data;
    if (!loaded || !s || !reseed.current) return;
    reseed.current = false;
    dispatch({ type: "settingsLoaded", settings: s });
  }, [loaded, settingsQuery.data]);

  // Routing status and the active pool entry are read from the shared settings
  // cache, which the proxy pool card refreshes after each write, so the two
  // cards always show the same state. The input below is only a draft.
  const cachedProxy = settingsQuery.data?.global_proxy ?? "";
  const globalProxyPoolEntry = settingsQuery.data?.global_proxy_pool_entry ?? null;
  React.useEffect(() => {
    if (loaded) dispatch({ type: "globalProxySynced", value: cachedProxy });
  }, [loaded, cachedProxy]);

  // A save's response may predate the last proxy change, so the proxy fields
  // keep their cached values: they are refreshed by reading the settings again.
  // Returns the settings it cached, for actions that apply them again.
  // savedInput names the input this save stored; the other inputs keep their unsaved edits.
  const apply = (saved: Settings, savedInput?: SettingsInput): Settings => {
    const cached = queryClient.getQueryData<Settings>(queryKeys.settings());
    const s = keepProxyFields(saved, cached);
    const reread = proxyReadAfterSave(queryClient, saved, cached);
    reseed.current = false;
    dispatch({ type: "settingsLoaded", settings: s, saved: savedInput });
    // Merged against the cache as it is when written: writeQueryData first
    // waits for reads to cancel, and a proxy save may land meanwhile.
    void writeQueryData<Settings>(queryClient, queryKeys.settings(), (old) => keepProxyFields(saved, old)).finally(() =>
      reread?.(),
    );
    return s;
  };
  const saveFailed = (e: Error) => toast.error(t("Save failed: {error}", { error: e.message }));

  const workersSave = useMutation({
    mutationFn: (n: number) => api.setSettings({ workers: n }),
    onSuccess: (s) => {
      apply(s, "workers");
      toast.success(t("Saved the concurrent worker agent count (applies to hunts started afterwards)"));
    },
    onError: saveFailed,
  });
  const saveWorkers = () => {
    const n = Number(workers);
    if (!Number.isInteger(n) || n <= 0) {
      toast.error(t("Concurrency must be an integer greater than 0"));
      return;
    }
    workersSave.mutate(n);
  };

  const pythonSave = useMutation({
    mutationFn: () => api.setSettings({ python_interpreter: pyInterp.trim() }),
    onSuccess: (s) => {
      apply(s, "pythonInterpreter");
      toast.success(t("Saved Python interpreter config"));
    },
    onError: saveFailed,
  });
  const retentionSave = useMutation({
    mutationFn: (days: number) => api.setSettings({ traffic_retention_days: days }),
    onSuccess: (s, days) => {
      apply(s);
      dispatch({ type: "retentionSaved", days: s.traffic_retention_days ?? 0 });
      toast.success(
        days === 0
          ? t("Traffic retention disabled; recorded traffic is kept forever")
          : t("Traffic older than {days} days will be deleted", { days }),
      );
    },
    onError: saveFailed,
  });
  const savingRetention = retentionSave.isPending;
  const saveRetention = () => {
    const raw = trafficRetention.trim();
    const days = Number(raw);
    if (!raw || !Number.isInteger(days) || days < 0) {
      toast.error(t("Retention must be a whole number of days (0 keeps traffic forever)"));
      return;
    }
    retentionSave.mutate(days);
  };

  const prune = useMutation({
    mutationFn: api.trafficPrune,
    onSuccess: (r) =>
      toast.success(t("Deleted {count} traffic records older than the retention window", { count: r.deleted })),
    onError: (e) => toast.error(t("Prune failed: {error}", { error: e.message })),
  });
  const pruning = prune.isPending;

  const pythonDetect = useMutation({
    mutationFn: api.detectPython,
    onSuccess: (r) => dispatch({ type: "runtimeChanged", patch: { pythonInterpreter: r.python_interpreter } }),
  });

  const trafficSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ traffic_capture: v }),
    onSuccess: (s) => {
      apply(s);
      if (s.browser_sync === "failed") {
        toast.warning(
          t(
            "Traffic capture saved, but the browser MCP could not be updated and does not follow it. See the server log.",
          ),
        );
      }
    },
    onError: (_, v) => dispatch({ type: "switchChanged", key: "trafficCapture", value: !v }), // revert on failure
  });
  const toggleTraffic = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "trafficCapture", value: v }); // optimistic
    trafficSave.mutate(v);
  };

  const toggleInjectPlanner = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "injectPlanner", value: v }); // optimistic
    api
      .setSettings({ constraints_inject_planner: v })
      .then(apply)
      .catch(() => dispatch({ type: "switchChanged", key: "injectPlanner", value: !v })); // revert on failure
  };

  const bindingSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ agent_traffic_binding: v }),
    onSuccess: (s, v) => {
      apply(s);
      toast.success(v ? t("Enabled automatic agent traffic binding") : t("Disabled automatic agent traffic binding"));
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "agentTrafficBinding", value: !v });
      saveFailed(e);
    },
  });
  const toggleAgentTrafficBinding = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "agentTrafficBinding", value: v });
    bindingSave.mutate(v);
  };

  const toggleInjectWorker = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "injectWorker", value: v }); // optimistic
    api
      .setSettings({ constraints_inject_worker: v })
      .then(apply)
      .catch(() => dispatch({ type: "switchChanged", key: "injectWorker", value: !v })); // revert on failure
  };

  const toggleNoaCompaction = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "noaCompaction", value: v }); // optimistic
    api
      .setSettings({ noa_compaction: v })
      .then((s) => {
        apply(s);
        toast.success(
          v
            ? t("Enabled noa context compaction (applies to runs started afterwards)")
            : t("Disabled noa context compaction (built-in compaction restored)"),
        );
      })
      .catch((e) => {
        dispatch({ type: "switchChanged", key: "noaCompaction", value: !v }); // revert on failure
        saveFailed(e as Error);
      });
  };

  // Persist a web-search patch (enable and/or backend). Optimistic with refetch.
  const webSearchSave = useMutation({
    mutationFn: api.setSettings,
    onSuccess: (s) => {
      apply(s);
      toast.success(t("Saved web search config"));
    },
    onError: async (e) => {
      saveFailed(e);
      await queryClient.cancelQueries({ queryKey: queryKeys.settings(), exact: true });
      const s = await queryClient
        .fetchQuery({ queryKey: queryKeys.settings(), queryFn: api.settings, staleTime: 0 })
        .catch(() => null);
      if (s) {
        dispatch({
          type: "webSearchChanged",
          patch: { enabled: !!s.web_search_enabled, backend: s.web_search_backend || "ddgs" },
        });
      }
    },
  });

  const braveKeySave = useMutation({
    mutationFn: () => api.setSettings({ brave_search_api_key: braveKeyInput }),
    onSuccess: (s) => {
      dispatch({ type: "apiKeySaved", provider: "brave", settings: apply(s) });
      toast.success(t("Saved Brave API Key"));
    },
    onError: saveFailed,
  });

  const tavilyKeySave = useMutation({
    mutationFn: () => api.setSettings({ tavily_search_api_key: tavilyKeyInput }),
    onSuccess: (s) => {
      dispatch({ type: "apiKeySaved", provider: "tavily", settings: apply(s) });
      toast.success(t("Saved Tavily API Key"));
    },
    onError: saveFailed,
  });

  const keenableKeySave = useMutation({
    mutationFn: () => api.setSettings({ keenable_search_api_key: keenableKeyInput }),
    onSuccess: (s) => {
      dispatch({ type: "apiKeySaved", provider: "keenable", settings: apply(s) });
      toast.success(t("Saved Keenable API Key"));
    },
    onError: saveFailed,
  });

  const proxySave = useMutation({
    mutationFn: () => api.setSettings({ web_search_proxy: proxyInput.trim() }),
    onSuccess: (s) => {
      apply(s, "webSearchProxy");
      toast.success(s.web_search_proxy ? t("Saved egress proxy") : t("Cleared egress proxy (direct connection)"));
    },
    onError: saveFailed,
  });

  // Shares its mutation key with the proxy pool's writes, so only one of them
  // runs at a time.
  const globalProxySave = useMutation({
    mutationKey: globalProxyMutationKey,
    mutationFn: () => api.setSettings({ global_proxy: globalProxyInput.trim() }),
    onMutate: () => beginProxyWrite(queryClient),
    // The response's proxy fields go into the cache first, so a save of
    // something else can't put the previous proxy back; both views are then
    // read again below.
    onSuccess: async (s) => {
      await writeQueryData<Settings>(queryClient, queryKeys.settings(), (old) => takeProxyFields(old, s));
      dispatch({ type: "globalProxySaved", value: s.global_proxy ?? "" });
      toast.success(s.global_proxy ? t("Saved global proxy") : t("Cleared global proxy (direct connection)"));
    },
    // The typed draft is kept on failure.
    onError: saveFailed,
    // A manual save deactivates the proxy pool, and the server saves before it
    // applies, so even a failed save may have changed both: read the
    // settings and the pool list again.
    onSettled: () => refreshProxyViews(queryClient),
  });
  const globalProxyBusy = useIsMutating({ mutationKey: globalProxyMutationKey }) > 0;
  // Unknown after a proxy write whose follow-up reads failed: the cached route may be stale.
  const proxyRouteKnown = useProxyRoute() === "known";
  // Text typed onto the hidden masked placeholder would be read as "keep the
  // saved proxy": Save would change nothing and Test would check the old one.
  const refuseTypedOverMask = () => {
    if (!typedOverMask(globalProxyInput)) return false;
    toast.error(t("That is the placeholder for a hidden saved value, not a proxy address."));
    return true;
  };
  // The draft is the saved proxy's placeholder: the field shows empty.
  const globalProxyKept = globalProxyInput.trim() === maskedPlaceholder;
  const saveGlobalProxy = () => {
    if (queryClient.isMutating({ mutationKey: globalProxyMutationKey }) > 0) return;
    if (refuseTypedOverMask()) return;
    globalProxySave.mutate();
  };

  // Test the proxy currently in the field (the masked placeholder means the saved one). Saves nothing.
  const globalProxyTest = useMutation({
    mutationFn: () => api.testGlobalProxy(globalProxyInput.trim()),
    onSuccess: (r) => {
      if (!r.ok) toast.error(t("Proxy test failed: {error}", { error: r.error || t("unknown error") }));
      else if (r.ip)
        toast.success(
          t("Proxy test succeeded · {latency} ms · egress IP {ip}", { latency: r.latency_ms ?? 0, ip: r.ip }),
        );
      else toast.success(t("Proxy test succeeded · {latency} ms", { latency: r.latency_ms ?? 0 }));
    },
    onError: (e) => toast.error(t("Proxy test failed: {error}", { error: e.message })),
  });

  // Run a real "test" search ("test") against the CURRENT form values (backend +
  // proxy + entered key), falling back to saved values server-side. Toasts result.
  const searchTest = useMutation({
    mutationFn: () =>
      api.testWebSearch({
        web_search_backend: backend,
        web_search_proxy: proxyInput.trim(),
        brave_search_api_key: braveKeyInput,
        tavily_search_api_key: tavilyKeyInput,
        keenable_search_api_key: keenableKeyInput,
      }),
    onSuccess: (r) => {
      if (r.ok)
        toast.success(
          t("Search test succeeded · {backend} returned {count} results", {
            backend: r.backend ?? "",
            count: r.count ?? 0,
          }),
        );
      else toast.error(t("Search test failed: {error}", { error: r.error || t("unknown error") }));
    },
    onError: (e) => toast.error(t("Search test failed: {error}", { error: e.message })),
  });

  const saving =
    pythonSave.isPending ||
    pythonDetect.isPending ||
    trafficSave.isPending ||
    bindingSave.isPending ||
    webSearchSave.isPending;
  const savingKey = braveKeySave.isPending;
  const savingTavilyKey = tavilyKeySave.isPending;
  const savingKeenableKey = keenableKeySave.isPending;
  const savingProxy = proxySave.isPending;
  const savingGlobalProxy = globalProxyBusy;
  const savingWorkers = workersSave.isPending;
  const testing = searchTest.isPending;
  const testingGlobalProxy = globalProxyTest.isPending;

  // brave-free selected but no key stored and none being entered → tool stays off.
  const braveNeedsKey = webSearch && backend === "brave-free" && !braveKeySet;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{t("System settings")}</h1>
        <p className="text-muted-foreground text-sm">{t("Global runtime switches")}</p>
        <EngineCredit className="mt-1" />
      </div>
      {!loaded && settingsQuery.isError && (
        <ReadErrorNotice error={settingsQuery.error} onRetry={() => void settingsQuery.refetch()} />
      )}

      {/* Multi-column instead of grid: the web search card is several times taller than the others and
          its height varies with the selected backend (brave/tavily key inputs are conditional). A grid
          would stretch the row to the tallest card and leave blank space beside the others, while columns
          balance-fill by content height. Card spacing uses mb rather than gap — in a multi-column layout
          column-gap only covers the gaps between columns; row spacing must come from the children. */}
      <div className="columns-1 gap-4 md:gap-6 lg:columns-2">
        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              {t("Traffic capture")}
            </CardTitle>
            <CardDescription>
              {t(
                "When enabled, every agent's HTTP traffic is stored in full through the recording proxy, and agents are injected with the traffic_search / traffic_get tools and proxy configuration (the prompt includes proxy notes).",
              )}
              <br />
              {t(
                "Leave it on. While it is off, requests inside TLS cannot be checked against the scope: hunts pause until it is on again, and chats stop.",
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-2.5">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="traffic-capture" className="text-sm font-normal text-muted-foreground">
                {trafficCapture
                  ? t("On · recording traffic and injecting proxy")
                  : t("Off · no agent or proxy recording, no proxy injection")}
              </Label>
              <Switch
                id="traffic-capture"
                checked={trafficCapture}
                disabled={!loaded || saving}
                onCheckedChange={toggleTraffic}
              />
            </div>
            {loaded && !trafficCapture && (
              <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-600 dark:text-amber-400">
                {t("Traffic capture is off: no hunt, chat or retest runs until it is on again.")}
              </p>
            )}
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <EraserIcon className="size-4" />
              {t("Traffic retention")}
            </CardTitle>
            <CardDescription>
              {t(
                "Delete recorded HTTP traffic older than the retention window to bound disk growth. Findings keep their bound evidence copies. 0 keeps traffic forever.",
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex items-end gap-2">
              <div className="flex flex-1 flex-col gap-1.5">
                <Label htmlFor="traffic-retention" className="text-sm font-normal text-muted-foreground">
                  {t("Retention (days)")}
                </Label>
                <Input
                  id="traffic-retention"
                  type="number"
                  min={0}
                  value={trafficRetention}
                  disabled={!loaded || savingRetention || pruning}
                  onChange={(e) => dispatch({ type: "retentionChanged", value: e.target.value })}
                />
              </div>
              <Button variant="outline" disabled={!loaded || savingRetention || pruning} onClick={saveRetention}>
                {savingRetention ? t("Saving…") : t("Save")}
              </Button>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs text-muted-foreground">{t("Prune now uses the saved retention window.")}</span>
              <Button variant="outline" disabled={!loaded || savingRetention || pruning} onClick={() => prune.mutate()}>
                {pruning ? t("Pruning…") : t("Prune now")}
              </Button>
            </div>
          </CardContent>
        </Card>

        <NoiseProfileCard />
        <DNSLogCard />
        <SSRFVerificationCard />

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              {t("Automatic agent traffic binding")}
            </CardTitle>
            <CardDescription id="agent-traffic-binding-description">
              {rich(
                t(
                  "On by default. When enabled, the report agent triggered on vulnerability creation reviews existing HTTP requests/responses and links the matching traffic before writing the report. <b>Reading packets and the extra tool calls increase token consumption.</b>",
                ),
              )}
              <br />
              {t(
                "Reporting still works for TCP, uncaptured traffic, or when no traffic matches. This switch does not affect traffic capture, manual binding, or viewing saved evidence. It takes effect for the next round of agents; once disabled, new automatic bindings are rejected immediately.",
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="agent-traffic-binding" className="text-sm font-normal text-muted-foreground">
              {agentTrafficBinding ? t("On · increases token consumption") : t("Off · manual binding still available")}
            </Label>
            <Switch
              id="agent-traffic-binding"
              aria-describedby="agent-traffic-binding-description"
              checked={agentTrafficBinding}
              disabled={!loaded || saving}
              onCheckedChange={toggleAgentTrafficBinding}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              {t("Global proxy")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "All agents' <b>target traffic</b> egresses through this proxy (hide the source IP / use a jump host). Supports <b>http / https / socks5</b>, optionally with <code>user:pass</code> authentication. Empty = direct connection.",
                ),
              )}
              <br />
              {rich(
                t(
                  "With <b>traffic capture</b> on, it acts as the recording proxy's <b>upstream</b> (traffic is still stored in full, then egresses through this proxy); with capture off, it is injected directly into the agent's bash / WebFetch egress. Independent of the web search proxy and the LLM proxy.",
                ),
              )}
              <br />
              {rich(
                t(
                  "<b>Note</b>: with <b>capture off</b>, socks5 relies on each CLI tool honoring <code>ALL_PROXY</code> (curl works; some tools may ignore it). If you mainly use socks5, enable traffic capture — on that path the MITM does the dialing itself, invisible to tools and reliably effective.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            <Label htmlFor="global-proxy" className="text-sm font-normal text-muted-foreground">
              {t("Proxy address")}
            </Label>
            <div className="flex items-center gap-2">
              <Input
                id="global-proxy"
                type="password"
                // Kept out of password managers, like the LLM API key field: a
                // filled-in login password would replace the draft.
                autoComplete="new-password"
                spellCheck={false}
                data-1p-ignore="true"
                data-lpignore="true"
                // A saved proxy comes back as a placeholder, which is never put in
                // the field: typed text can't mix with it. Emptying the field keeps
                // the saved proxy; Clear switches to direct.
                placeholder={
                  globalProxyKept
                    ? t(
                        "A proxy is saved (hidden). Type a new address to replace it, or Clear for a direct connection.",
                      )
                    : t("socks5://user:pass@host:1080 or http://host:port (empty = direct)")
                }
                value={globalProxyKept ? "" : globalProxyInput}
                disabled={!loaded || savingGlobalProxy}
                onChange={(e) =>
                  // Emptied (spaces too): back to the saved value, unedited, so
                  // later changes from elsewhere reach the field again. Direct
                  // routing takes Clear.
                  {
                    const value = e.target.value;
                    if (value.trim() === "") dispatch({ type: "globalProxySaved", value: cachedProxy });
                    // A pasted placeholder is not an address (it would mean "keep").
                    else if (isMasked(value))
                      toast.error(t("That is the placeholder for a hidden saved value, not a proxy address."));
                    else dispatch({ type: "globalProxyChanged", value });
                  }
                }
              />
              {globalProxyKept && (
                <Button
                  type="button"
                  variant="outline"
                  disabled={!loaded || savingGlobalProxy}
                  onClick={() => dispatch({ type: "globalProxyChanged", value: "" })}
                >
                  {t("Clear")}
                </Button>
              )}
              <Button
                type="button"
                variant="outline"
                onClick={() => {
                  if (!refuseTypedOverMask()) globalProxyTest.mutate();
                }}
                disabled={!loaded || testingGlobalProxy || !globalProxyInput.trim()}
              >
                {testingGlobalProxy ? t("Testing…") : t("Test connection")}
              </Button>
              <Button type="button" onClick={saveGlobalProxy} disabled={!loaded || savingGlobalProxy}>
                {t("Save")}
              </Button>
            </div>
            {settingsQuery.data && !proxyRouteKnown && (
              <p className="flex flex-wrap items-center gap-2 text-destructive text-xs" role="alert">
                {t("Routing unknown: the settings could not be read again after the last proxy change.")}
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={globalProxyBusy}
                  onClick={() => void retryProxyViews(queryClient)}
                >
                  {t("Retry")}
                </Button>
              </p>
            )}
            {settingsQuery.data && proxyRouteKnown && (
              <p className="text-muted-foreground text-xs">
                {cachedProxy
                  ? t("Configured · target traffic is set to egress through this proxy")
                  : t("Not configured · target traffic is set to egress directly")}
              </p>
            )}
            {proxyRouteKnown && globalProxyPoolEntry && (
              <p className="text-muted-foreground text-xs">
                {t("Activated from the proxy pool entry {label}. Saving an address here deactivates the pool.", {
                  label: globalProxyPoolEntry.label,
                })}
              </p>
            )}
            {showSandboxGlobalProxyWarning(settingsQuery.data, proxyRouteKnown) && (
              <p
                role="status"
                className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-amber-600 text-xs dark:text-amber-400"
              >
                {rich(
                  t(
                    "Sandbox mode is required, and the runner does not have <code>ARTEX_EGRESS_UPSTREAM_PROXY</code> configured. Sandboxed workers ignore the Global proxy setting and need that runner variable to route through an upstream proxy.",
                  ),
                )}
              </p>
            )}
          </CardContent>
        </Card>

        <ProxyPoolCard />

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("Operation constraint injection")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  'When enabled, each hunt\'s <b>operation constraints</b> (the allow/deny entries maintained under "Operation constraints" in the hunt overview) are spliced into the corresponding agent\'s system prompt to bound the exploration scope (e.g. "only test the current port", "no brute forcing").',
                ),
              )}
              <br />
              {rich(
                t(
                  "You can control injection into the <b>planner</b> and the <b>worker</b> separately; both are on by default. Switching takes effect immediately (read on the next turn) without rebuilding agents. When off, the agent no longer sees the constraints.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-planner" className="text-sm font-normal text-muted-foreground">
                {injectPlanner ? t("Inject into planner · On") : t("Inject into planner · Off")}
              </Label>
              <Switch
                id="inject-planner"
                checked={injectPlanner}
                disabled={!loaded}
                onCheckedChange={toggleInjectPlanner}
              />
            </div>
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-worker" className="text-sm font-normal text-muted-foreground">
                {injectWorker ? t("Inject into worker · On") : t("Inject into worker · Off")}
              </Label>
              <Switch
                id="inject-worker"
                checked={injectWorker}
                disabled={!loaded}
                onCheckedChange={toggleInjectWorker}
              />
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <FlaskConicalIcon className="size-4" />
              {t("Experimental features")}
            </CardTitle>
            <CardDescription>
              {t(
                "Mechanisms still being validated, off by default. They may change agent behavior or affect stability; enable only after understanding the impact.",
              )}
              <br />
              {rich(
                t(
                  "<b>noa context compaction</b>: the model actively compacts long conversation history (norma v0.4.0). When enabled, the four agent types integrated into the platform (<b>planner / worker / main agent / chat</b>) switch to noa-managed context in place of the built-in compaction, and the pre-compaction originals are archived under the hunt working directory for later review. Switching takes effect immediately (for runs started afterwards) without rebuilding agents; when disabled, the built-in compaction is restored immediately.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="noa-compaction" className="text-sm font-normal text-muted-foreground">
              {noaCompaction ? t("noa context compaction · On") : t("noa context compaction · Off")}
            </Label>
            <Switch
              id="noa-compaction"
              checked={noaCompaction}
              disabled={!loaded}
              onCheckedChange={toggleNoaCompaction}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <SearchIcon className="size-4" />
              {t("Web search")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "This is the web search <b>master switch + source config</b>. Only when it is enabled can <b>each agent's config</b> separately choose whether to enable <b>web_search</b> (returns only titles/links/snippets without fetching bodies; fetching is handled by WebFetch). Web search does <b>not</b> go through the recording proxy and is independent of traffic capture.",
                ),
              )}
              <br />
              {rich(
                t(
                  "Sources: <b>DuckDuckGo (ddgs)</b> (no key needed), <b>Brave</b> (requires a Brave API Key), <b>Tavily</b> (requires a Tavily API Key), <b>Keenable</b> (no key needed; a key raises the limit) or <b>DeepSeek</b> (reuses the current LLM config). When the master switch is off, the per-agent web search switches are unavailable.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="web-search" className="text-sm font-normal text-muted-foreground">
                {webSearch
                  ? t("Master switch on · can be enabled per agent config")
                  : t("Off · agents cannot enable web search")}
              </Label>
              <Switch
                id="web-search"
                checked={webSearch}
                disabled={!loaded || saving}
                onCheckedChange={(v) => {
                  dispatch({ type: "webSearchChanged", patch: { enabled: v } }); // optimistic
                  webSearchSave.mutate({ web_search_enabled: v });
                }}
              />
            </div>

            {webSearch && (
              <div className="flex items-center justify-between gap-4">
                <Label className="text-sm font-normal text-muted-foreground">{t("Search source")}</Label>
                <Select
                  value={backend}
                  disabled={!loaded || saving}
                  onValueChange={(v) => {
                    dispatch({ type: "webSearchChanged", patch: { backend: v } }); // optimistic
                    webSearchSave.mutate({ web_search_backend: v });
                  }}
                >
                  <SelectTrigger className="w-48 shrink-0">
                    <SelectValue placeholder={t("Choose a source")} />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ddgs">{t("DuckDuckGo (ddgs · free, no key)")}</SelectItem>
                    <SelectItem value="brave-free">{t("Brave (requires key)")}</SelectItem>
                    <SelectItem value="tavily">{t("Tavily (requires key)")}</SelectItem>
                    <SelectItem value="keenable">{t("Keenable (keyless, optional key)")}</SelectItem>
                    <SelectItem value="deepseek">{t("DeepSeek (official)")}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}

            {webSearch && backend === "deepseek" && (
              <div className="border-border/60 bg-muted/30 flex flex-col gap-2 rounded-md border p-3">
                <p className="text-sm font-medium">{t("DeepSeek official web search")}</p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  {rich(
                    t(
                      "This source directly reuses the <b>currently active LLM config</b>. It therefore supports <b>official DeepSeek models only</b>, and that config <b>must use the anthropic protocol</b> — DeepSeek's OpenAI-protocol endpoint does not support server-side search. This source may stop working after switching LLM configs.",
                    ),
                  )}
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  {rich(
                    t(
                      "Unlike other sources, the search runs <b>server-side on DeepSeek</b>: each search consumes an extra model call (incurring token costs), search requests <b>do not go through the egress proxy above</b> and are <b>not recorded as traffic</b>; results contain <b>titles and links only</b> (no snippets); use WebFetch when you need the page body.",
                    ),
                  )}
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  {t(
                    'Verify these conditions yourself; the system does not block on them. Use the "Test search" button below to run a real search and check.',
                  )}
                </p>
              </div>
            )}

            {webSearch && backend === "brave-free" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="brave-key" className="text-sm font-normal text-muted-foreground">
                  Brave Search API Key
                  {braveKeySet && <span className="ms-2 text-xs text-emerald-500">{t("Configured")}</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="brave-key"
                    type="password"
                    autoComplete="off"
                    placeholder={braveKeySet ? t("Configured (leave empty to keep)") : t("Enter Brave API Key")}
                    value={braveKeyInput}
                    disabled={!loaded || savingKey}
                    onChange={(e) => dispatch({ type: "apiKeyInputChanged", provider: "brave", input: e.target.value })}
                  />
                  <Button
                    type="button"
                    onClick={() => braveKeySave.mutate()}
                    disabled={!loaded || savingKey || braveKeyInput.trim() === ""}
                  >
                    {t("Save")}
                  </Button>
                </div>
                {braveNeedsKey && (
                  <p className="text-xs text-amber-500">
                    {t(
                      "Brave is selected but no key is configured — the search tool stays disabled until you save one.",
                    )}
                  </p>
                )}
                <p className="text-muted-foreground text-xs">
                  {t(
                    "Brave's Search API is paid: a card is required, and a monthly credit covers light use. Get a key at https://brave.com/search/api/.",
                  )}
                </p>
              </div>
            )}

            {webSearch && backend === "tavily" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="tavily-key" className="text-sm font-normal text-muted-foreground">
                  Tavily Search API Key
                  {tavilyKeySet && <span className="ms-2 text-xs text-emerald-500">{t("Configured")}</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="tavily-key"
                    type="password"
                    autoComplete="off"
                    placeholder={
                      tavilyKeySet ? t("Configured (leave empty to keep)") : t("Enter Tavily API Key (tvly-…)")
                    }
                    value={tavilyKeyInput}
                    disabled={!loaded || savingTavilyKey}
                    onChange={(e) =>
                      dispatch({ type: "apiKeyInputChanged", provider: "tavily", input: e.target.value })
                    }
                  />
                  <Button
                    type="button"
                    onClick={() => tavilyKeySave.mutate()}
                    disabled={!loaded || savingTavilyKey || tavilyKeyInput.trim() === ""}
                  >
                    {t("Save")}
                  </Button>
                </div>
                {webSearch && backend === "tavily" && !tavilyKeySet && (
                  <p className="text-xs text-amber-500">
                    {t(
                      "Tavily is selected but no key is configured — the search tool stays disabled until you save one.",
                    )}
                  </p>
                )}
                <p className="text-muted-foreground text-xs">
                  {t("Register and get an API key at https://tavily.com.")}
                </p>
              </div>
            )}

            {webSearch && backend === "keenable" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="keenable-key" className="text-sm font-normal text-muted-foreground">
                  {t("Keenable Search API Key (optional)")}
                  {keenableKeySet && <span className="ms-2 text-xs text-emerald-500">{t("Configured")}</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="keenable-key"
                    type="password"
                    autoComplete="off"
                    placeholder={
                      keenableKeySet
                        ? t("Configured (leave empty to keep)")
                        : t("Optional: leave empty for the keyless endpoint")
                    }
                    value={keenableKeyInput}
                    disabled={!loaded || savingKeenableKey}
                    onChange={(e) =>
                      dispatch({ type: "apiKeyInputChanged", provider: "keenable", input: e.target.value })
                    }
                  />
                  <Button
                    type="button"
                    onClick={() => keenableKeySave.mutate()}
                    disabled={!loaded || savingKeenableKey || keenableKeyInput.trim() === ""}
                  >
                    {t("Save")}
                  </Button>
                </div>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  {rich(
                    t(
                      "Queries leave this instance and go to api.keenable.ai. The request carries <b>X-Keenable-Title: ARTEX</b> so the provider can identify the caller. With no key, the public endpoint is rate-limited per IP; a key raises the limit, but the backend works without one.",
                    ),
                  )}
                </p>
              </div>
            )}

            {webSearch && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="ws-proxy" className="text-sm font-normal text-muted-foreground">
                  {t("Egress proxy (optional)")}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="ws-proxy"
                    autoComplete="off"
                    placeholder={t("http://host:port or socks5://host:port (empty = direct)")}
                    value={proxyInput}
                    disabled={!loaded || savingProxy}
                    onChange={(e) => dispatch({ type: "webSearchChanged", patch: { proxy: e.target.value } })}
                  />
                  <Button type="button" onClick={() => proxySave.mutate()} disabled={!loaded || savingProxy}>
                    {t("Save")}
                  </Button>
                </div>
                <p className="text-muted-foreground text-xs">
                  {t(
                    "A dedicated egress proxy used only to reach search endpoints (VPN/SOCKS etc.). Unrelated to the traffic-recording MITM proxy; use it to reach endpoints when the network is blocked.",
                  )}
                </p>
              </div>
            )}

            {webSearch && (
              <div className="flex items-center justify-between gap-4 border-t pt-4">
                <p className="text-muted-foreground text-xs">
                  {t('Run a real "test" search with the current config (source + proxy + key) to verify it works.')}
                </p>
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => searchTest.mutate()}
                  disabled={!loaded || testing}
                  className="shrink-0"
                >
                  {testing ? t("Testing…") : t("Test search")}
                </Button>
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              {t("Custom scripts · Python interpreter")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "Custom <b>script</b> tools run Python with it. Auto-detected at startup (python3 first); you can enter an absolute path to a venv / specific version here; leave empty to auto-detect at runtime.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                className="font-mono text-sm"
                placeholder={t("/usr/bin/python3 (empty = auto-detect)")}
                value={pyInterp}
                disabled={!loaded || saving}
                onChange={(e) => dispatch({ type: "runtimeChanged", patch: { pythonInterpreter: e.target.value } })}
              />
              <Button variant="outline" onClick={() => pythonDetect.mutate()} disabled={!loaded || saving}>
                {t("Re-detect")}
              </Button>
              <Button onClick={() => pythonSave.mutate()} disabled={!loaded || saving}>
                {t("Save")}
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <CpuIcon className="size-4" />
              {t("Work concurrency · worker agent count")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "The number of worker agents running concurrently per hunt (default 3). Higher values mean more parallel probing and higher consumption. Changes <b>apply to hunts started afterwards</b>; running hunts are unaffected.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                type="number"
                min={1}
                className="w-32 font-mono text-sm"
                placeholder="3"
                value={workers}
                disabled={!loaded || savingWorkers}
                onChange={(e) => dispatch({ type: "runtimeChanged", patch: { workers: e.target.value } })}
              />
              <Button onClick={saveWorkers} disabled={!loaded || savingWorkers}>
                {t("Save")}
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyboardIcon className="size-4" />
              {t("Chat input send key binding")}
            </CardTitle>
            <CardDescription>
              {t(
                "Shared by the main-agent chat inputs on the chat page and hunt details; takes effect immediately on selection, no saving needed.",
              )}
              <br />
              {rich(
                t(
                  "This preference <b>lives only in this browser</b>, does not sync with the account, and must be set again after switching browsers or clearing site data.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="chat-send-mode" className="text-sm font-normal text-muted-foreground">
              {t("Send mode")}
            </Label>
            <Select value={sendMode} onValueChange={(v) => setChatSendMode(v as ChatSendMode)}>
              <SelectTrigger id="chat-send-mode" className="w-72">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {CHAT_SEND_MODE_OPTIONS.map((option) => (
                  <SelectItem key={option.value} value={option.value}>
                    {option.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

function DNSLogCard() {
  const [saved, setSaved] = React.useState<Awaited<ReturnType<typeof api.dnslogSettings>> | null>(null);
  const [form, setForm] = React.useState({ enabled: false, server: "", domain: "" });
  const [token, setToken] = React.useState<string | undefined>();
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  const apply = React.useCallback((value: Awaited<ReturnType<typeof api.dnslogSettings>>) => {
    setSaved(value);
    setForm({ enabled: value.enabled, server: value.server, domain: value.domain });
    setToken(undefined);
    setError("");
  }, []);
  const load = React.useCallback(() => {
    setBusy(true);
    api
      .dnslogSettings()
      .then(apply)
      .catch((e: Error) => setError(e.message))
      .finally(() => setBusy(false));
  }, [apply]);
  React.useEffect(load, [load]);
  const dirty =
    !saved ||
    token !== undefined ||
    form.enabled !== saved.enabled ||
    form.server !== saved.server ||
    form.domain !== saved.domain;
  const save = async () => {
    setBusy(true);
    try {
      apply(await api.setDNSLogSettings({ ...form, token }));
      toast.success(t("Saved"));
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  };
  const test = async () => {
    setBusy(true);
    try {
      await api.testDNSLog();
      toast.success(t("Success"));
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card className="mb-4 break-inside-avoid md:mb-6" data-testid="dnslog-settings">
      <CardHeader>
        <CardTitle>DNSLog (Interactsh)</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <p className="text-muted-foreground text-xs">
          {t(
            "Off: hunts use callback addresses of AutoAR itself, if it has a public address. What arrives there is on AutoAR's Blind XSS page.",
          )}
        </p>
        {error && <p role="alert">{error}</p>}
        {!saved && (
          <Button variant="outline" disabled={busy} onClick={load}>
            {busy ? t("Loading…") : t("Reload")}
          </Button>
        )}
        <div className="flex items-center justify-between">
          <Label htmlFor="dnslog-enabled">{t("Enable")}</Label>
          <Switch
            id="dnslog-enabled"
            checked={form.enabled}
            disabled={!saved || busy}
            onCheckedChange={(enabled) => setForm({ ...form, enabled })}
          />
        </div>
        <Label htmlFor="dnslog-server">{t("URL")}</Label>
        <Input
          id="dnslog-server"
          value={form.server}
          placeholder="https://dnslog.example.com"
          disabled={!saved || busy}
          onChange={(e) => setForm({ ...form, server: e.target.value })}
        />
        <Label htmlFor="dnslog-domain">{t("Domain")}</Label>
        <Input
          id="dnslog-domain"
          value={form.domain}
          placeholder="callbacks.example.com"
          disabled={!saved || busy}
          onChange={(e) => setForm({ ...form, domain: e.target.value })}
        />
        <Label htmlFor="dnslog-token">{t("Token")}</Label>
        <div className="flex gap-2">
          <Input
            id="dnslog-token"
            type="password"
            autoComplete="new-password"
            value={token ?? ""}
            placeholder={token === undefined && saved?.token_set ? t("Configured") : ""}
            disabled={!saved || busy}
            onChange={(e) => setToken(e.target.value)}
          />
          <Button variant="outline" disabled={!saved || busy} onClick={() => setToken("")}>
            {t("Clear")}
          </Button>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button disabled={!saved || busy || !dirty} onClick={() => void save()}>
            {t("Save")}
          </Button>
          <Button variant="outline" disabled={!saved?.enabled || busy || dirty} onClick={() => void test()}>
            {t("Test connection")}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
