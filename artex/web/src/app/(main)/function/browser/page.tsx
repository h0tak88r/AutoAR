"use client";

import * as React from "react";

import {
  ArrowLeftIcon,
  ArrowRightIcon,
  BotIcon,
  GlobeIcon,
  HandIcon,
  Loader2Icon,
  PlayIcon,
  PlusIcon,
  RotateCwIcon,
  ShieldAlertIcon,
  UndoIcon,
  XIcon,
} from "lucide-react";

import { ReadErrorNotice } from "@/components/read-error-notice";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useCurrentUser } from "@/hooks/use-current-user";
import { usePageShown } from "@/hooks/use-page-shown";
import { useQueryState } from "@/hooks/use-query-state";
import { t } from "@/i18n";
import { api, browserQuery, openSSE } from "@/lib/api";
import { ApiError } from "@/lib/api-fetch";
import { sendInOrder } from "@/lib/in-order";
import { MOCK } from "@/lib/mock/enabled";
import { updateQuery } from "@/lib/navigation";
import { setVisibleInterval } from "@/lib/polling";
import type {
  RunBrowser,
  SharedBrowserAction,
  SharedBrowserInput,
  SharedBrowserStatus,
  SignInOffer,
} from "@/lib/types";
import { cn } from "@/lib/utils";

import { SaveSignIn } from "./_components/save-sign-in";
import { initSharedBrowserPageState, sharedBrowserPageReducer } from "./_state/shared-browser-page.reducer";

// The live view of a browser the agents drive through the browser MCP: the one of a
// run, picked from the list, or the shared browser where the server has one. The page
// shows its viewed tab live (CDP screencast frames over SSE). Take over to solve a
// CAPTCHA, enter an OTP or sign in; the agent's browser tools wait while you hold
// control, and continue in the same tab with the same cookies after Hand back. See
// server/sharedbrowser.go and server/run_browser_view.go.

const LIST_MS = 5_000;

const EMPTY: SharedBrowserStatus = {
  enabled: true,
  running: false,
  headed: false,
  tabs: [],
  viewed: "",
  operator: false,
  agent: "",
  width: 1280,
  height: 800,
};

// CDP modifier bits: Alt=1, Ctrl=2, Meta=4, Shift=8.
function modifiers(e: { altKey: boolean; ctrlKey: boolean; metaKey: boolean; shiftKey: boolean }): number {
  return (e.altKey ? 1 : 0) | (e.ctrlKey ? 2 : 0) | (e.metaKey ? 4 : 0) | (e.shiftKey ? 8 : 0);
}

// The character a key types, for keyDown events: printable keys and Enter.
function keyText(key: string): string | undefined {
  if (key.length === 1) return key;
  if (key === "Enter") return "\r";
  return undefined;
}

const BUTTONS: Record<number, "left" | "middle" | "right"> = { 0: "left", 1: "middle", 2: "right" };

function tabLabel(tab: { title: string; url: string }): string {
  const title = tab.title.trim();
  if (title) return title.length > 60 ? `${title.slice(0, 60)}…` : title;
  return tab.url || t("New tab");
}

export default function BrowserPage() {
  const [id, setId] = useQueryState("id", "");
  const [list, setList] = React.useState<{ shared: boolean; items: RunBrowser[] }>();
  const [error, setError] = React.useState<Error | null>(null);
  const { username } = useCurrentUser();
  const shared = MOCK || list?.shared;

  const load = React.useCallback(
    () =>
      api.runBrowsers().then((l) => {
        setList(l);
        setError(null);
      }, setError),
    [],
  );
  React.useEffect(() => {
    if (shared) return;
    void load(); // also for the name of the hunt above the picture
    if (!id) return setVisibleInterval(load, LIST_MS);
  }, [id, shared, load]);

  if (id) return <LiveBrowser key={id} id={id} name={list?.items.find((b) => b.id === id)?.name} />;
  if (shared) return <LiveBrowser id="" />;
  return (
    <div className="flex flex-1 flex-col gap-3">
      <div>
        <h1 className="font-semibold text-xl tracking-tight">{t("Browser")}</h1>
        <p className="text-muted-foreground text-sm">
          {t("The browsers your agents have open. Choose one to watch it or to take over.")}
        </p>
      </div>
      {!list && error && <ReadErrorNotice error={error} onRetry={() => void load()} />}
      {list?.items.length === 0 && (
        <p className="rounded-lg border p-4 text-muted-foreground text-sm">
          {t("No agent has a browser open right now.")}
        </p>
      )}
      {list && list.items.length > 0 && (
        <Card className="overflow-hidden py-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("AutoAi run")}</TableHead>
                <TableHead className="w-2/3">{t("Page")}</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {list.items.map((b) => (
                <TableRow key={b.id} className="cursor-pointer" onClick={() => setId(b.id)}>
                  <TableCell className="whitespace-normal">
                    <button type="button" className="text-start font-medium">
                      {b.name}
                    </button>
                    <div className="text-muted-foreground text-xs">{b.agent}</div>
                  </TableCell>
                  <TableCell className="min-w-40 max-w-0">
                    <div className="truncate">{b.title}</div>
                    <div className="truncate font-mono text-muted-foreground text-xs">{b.url}</div>
                  </TableCell>
                  <TableCell>
                    {b.operator && <ControlBadge name={b.operator_name === username ? "" : b.operator_name} />}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Card>
      )}
    </div>
  );
}

// Who holds the browser; no name is you.
function ControlBadge({ name }: { name?: string }) {
  return (
    <Badge className="gap-1 bg-amber-500/15 text-amber-700 dark:text-amber-300">
      <HandIcon className="size-3" />
      {name ? t("{name} has control", { name }) : t("You have control")}
    </Badge>
  );
}

// id is the browser of a run; empty means the shared browser.
function LiveBrowser({ id, name }: { id: string; name?: string }) {
  const [state, dispatch] = React.useReducer(sharedBrowserPageReducer, EMPTY, initSharedBrowserPageState);
  const { status, frame, connected } = state;
  const { value: address, editing: editingAddress } = state.address;
  const { pending: busy, error } = state.requests.control;

  const viewRef = React.useRef<HTMLDivElement>(null);
  const imgRef = React.useRef<HTMLImageElement>(null);
  // Where the picture was at the press. Taking control moves it, and the release belongs to the same place.
  const pressed = React.useRef<DOMRect | null>(null);
  const lastMove = React.useRef(0);
  const operatorRef = React.useRef(false);

  // One person at a time has the browser of a run. The shared one asks for no name.
  const { username } = useCurrentUser();
  const other = (id && status.operator && status.operator_name !== username && status.operator_name) || "";
  const mine = status.operator && !other;
  operatorRef.current = mine;

  const viewedTab = status.tabs.find((tab) => tab.id === status.viewed);

  // Keep the address bar on the viewed tab's URL unless the operator is typing.
  React.useEffect(() => {
    if (!editingAddress) dispatch({ type: "addressChanged", patch: { value: viewedTab?.url ?? "" } });
  }, [viewedTab?.url, editingAddress]);

  // Live view: status and frame events, for as long as the page can be seen.
  const shown = usePageShown();
  React.useEffect(() => {
    if (MOCK || !shown) return;
    let es: ReturnType<typeof openSSE> | null = null;
    let closed = false;
    const open = () => {
      es = openSSE(`/api/browser/stream${browserQuery(id)}`);
      es.onopen = () => dispatch({ type: "connectionChanged", connected: true });
      es.onerror = () => {
        dispatch({ type: "connectionChanged", connected: false }); // The stream reconnects by itself.
        if (id) void look(); // unless the run is over
      };
      es.onmessage = (e) => {
        try {
          const ev = JSON.parse(e.data) as
            | { type: "status"; status: SharedBrowserStatus }
            | { type: "frame"; data: string };
          if (ev.type === "status")
            dispatch({ type: "statusChanged", status: { ...ev.status, tabs: ev.status.tabs ?? [] } });
          else if (ev.type === "frame") dispatch({ type: "frameReceived", frame: ev.data });
        } catch {
          /* ignore a malformed event */
        }
      };
    };
    // The stream gives no reason when there is no such browser: read the status first.
    const look = () =>
      api
        .browserStatus(id)
        .then((s) => {
          if (closed) return;
          dispatch({ type: "statusChanged", status: s });
          if (s.enabled && !es) open();
        })
        .catch((e: unknown) => {
          if (closed) return;
          if (id && e instanceof ApiError && e.status === 404) {
            es?.close();
            dispatch({ type: "statusChanged", status: { ...EMPTY, enabled: false } });
          } else if (!es) {
            dispatch({ type: "request/failed", key: "control", error: e instanceof Error ? e.message : String(e) });
          }
        });
    void look();
    return () => {
      closed = true;
      es?.close();
    };
  }, [id, shown]);

  const run = React.useCallback(async (fn: () => Promise<SharedBrowserStatus | undefined>) => {
    dispatch({ type: "request/started", key: "control" });
    try {
      const s = await fn();
      if (s) dispatch({ type: "statusChanged", status: { ...s, tabs: s.tabs ?? [] } });
    } catch (e) {
      dispatch({ type: "request/failed", key: "control", error: e instanceof Error ? e.message : String(e) });
    } finally {
      dispatch({ type: "request/finished", key: "control" });
    }
  }, []);

  const control = React.useCallback(
    (action: SharedBrowserAction, target?: string) => run(() => api.browserControl(id, action, target)),
    [id, run],
  );

  // Hand back asks first whether to keep a sign-in, when the browser of a hunt has a new one.
  const [offer, setOffer] = React.useState<SignInOffer | null>(null);
  const handBack = () =>
    run(async () => {
      const found = id ? await api.browserSignIn(id).catch(() => null) : null;
      if (!found?.offer) return api.browserControl(id, "release");
      setOffer(found);
    });

  const queue = React.useMemo(
    () =>
      sendInOrder(
        (events: SharedBrowserInput[]) => api.browserInput(id, events),
        (e) => dispatch({ type: "request/failed", key: "control", error: e instanceof Error ? e.message : String(e) }),
      ),
    [id],
  );
  const send = (ev: SharedBrowserInput) => {
    if (!other) queue(ev); // otherwise you watch
  };

  // Pointer position as fractions of the frame; the server maps them to page pixels.
  const point = (e: { clientX: number; clientY: number }) => {
    const r = pressed.current ?? imgRef.current?.getBoundingClientRect();
    if (!r || r.width === 0 || r.height === 0) return { x: 0, y: 0 };
    return { x: (e.clientX - r.left) / r.width, y: (e.clientY - r.top) / r.height };
  };

  const onMouseDown = (e: React.MouseEvent) => {
    e.preventDefault();
    viewRef.current?.focus({ preventScroll: true }); // or the click lands beside its target
    pressed.current = imgRef.current?.getBoundingClientRect() ?? null;
    send({
      kind: "mouse",
      type: "mousePressed",
      ...point(e),
      button: BUTTONS[e.button] ?? "left",
      clickCount: e.detail || 1,
      modifiers: modifiers(e),
    });
  };
  const onMouseUp = (e: React.MouseEvent) => {
    e.preventDefault();
    send({
      kind: "mouse",
      type: "mouseReleased",
      ...point(e),
      button: BUTTONS[e.button] ?? "left",
      clickCount: e.detail || 1,
      modifiers: modifiers(e),
    });
    pressed.current = null;
  };
  const onMouseMove = (e: React.MouseEvent) => {
    // Hover only matters once you hold control (sliders, press-and-hold checks).
    if (!operatorRef.current && !pressed.current) return;
    const now = performance.now();
    if (now - lastMove.current < 40 && !pressed.current) return;
    lastMove.current = now;
    send({
      kind: "mouse",
      type: "mouseMoved",
      ...point(e),
      button: pressed.current ? "left" : "none",
      modifiers: modifiers(e),
    });
  };
  const onWheel = (e: React.WheelEvent) => {
    if (!operatorRef.current) return; // scrolling on to the rest of the picture is not input
    send({ kind: "wheel", ...point(e), deltaX: e.deltaX, deltaY: e.deltaY, modifiers: modifiers(e) });
  };
  const onKey = (type: "keyDown" | "keyUp") => (e: React.KeyboardEvent) => {
    // Keep browser shortcuts for the page except copy/paste, which the clipboard needs.
    const mod = e.ctrlKey || e.metaKey;
    if (mod && (e.key === "v" || e.key === "c")) return;
    e.preventDefault();
    send({
      kind: "key",
      type,
      key: e.key,
      code: e.code,
      keyCode: e.keyCode,
      modifiers: modifiers(e),
      text: keyText(e.key),
    });
  };
  const onPaste = (e: React.ClipboardEvent) => {
    const text = e.clipboardData.getData("text");
    if (text) {
      e.preventDefault();
      send({ kind: "text", text });
    }
  };

  const submitAddress = (e: React.FormEvent) => {
    e.preventDefault();
    dispatch({ type: "addressChanged", patch: { editing: false } });
    if (address.trim()) void control("goto", address.trim());
  };

  const locked = !status.running || busy || other !== "";
  let holder: "operator" | "agent" | "idle" = "idle";
  if (status.operator) holder = "operator";
  else if (status.agent) holder = "agent";

  // What the view shows before the first frame arrives.
  let placeholder: React.ReactNode;
  if (MOCK) {
    placeholder = <span>{t("The live browser view needs the AutoAi backend.")}</span>;
  } else if (status.running) {
    placeholder = <span>{t("Waiting for the first frame…")}</span>;
  } else if (id) {
    placeholder = (
      <span>{t("This browser is closed at the moment. The picture comes back when the agent opens it again.")}</span>
    );
  } else {
    placeholder = (
      <>
        <span>
          {t(
            "The shared browser starts when an agent first uses a browser tool. Start it now to sign in to the target before an AutoAi run starts.",
          )}
        </span>
        {status.error && <span className="text-red-600 dark:text-red-400">{status.error}</span>}
        <Button size="sm" disabled={busy} onClick={() => void run(() => api.browserStart())}>
          {busy ? <Loader2Icon className="size-3.5 animate-spin" /> : <PlayIcon className="size-3.5" />}
          {t("Start browser")}
        </Button>
      </>
    );
  }

  return (
    <div className="flex flex-1 flex-col gap-3">
      <div className="flex flex-wrap items-end justify-between gap-2">
        {/* The text gives way to the badge, or the picture below jumps when somebody takes over. */}
        <div className="min-w-0 flex-1 basis-80">
          {id && (
            <Button size="sm" variant="ghost" className="-ms-2.5" onClick={() => updateQuery({ id: null })}>
              <ArrowLeftIcon className="size-3.5" />
              {t("All browsers")}
            </Button>
          )}
          <h1 className="text-xl font-semibold tracking-tight">{id ? (name ?? t("Browser")) : t("Shared browser")}</h1>
          <p className="text-muted-foreground text-sm">
            {t(
              "The browser your agents drive. Take over to solve a CAPTCHA, enter a code or sign in, then hand it back; the agent continues in the same tab.",
            )}
          </p>
        </div>
        <div className="flex items-center gap-2">
          {holder === "operator" && <ControlBadge name={other} />}
          {holder === "agent" && (
            <Badge variant="secondary" className="gap-1">
              <BotIcon className="size-3" />
              {t("Agent driving: {agent}", { agent: status.agent })}
            </Badge>
          )}
          {holder === "idle" && status.running && <Badge variant="outline">{t("Idle")}</Badge>}
          {status.running && !connected && <Badge variant="outline">{t("Reconnecting…")}</Badge>}
        </div>
      </div>

      {!status.enabled && (
        <div className="rounded-lg border p-4 text-sm text-muted-foreground">{t("This browser has ended.")}</div>
      )}

      {!id && status.enabled && !status.headed && (
        <div className="flex flex-wrap items-center gap-2 rounded-lg border border-amber-500/50 bg-amber-500/10 px-3 py-2 text-sm">
          <ShieldAlertIcon className="size-4 shrink-0 text-amber-600 dark:text-amber-400" />
          <span>
            {t(
              "This shared browser is running headless. Interactive logins that need a real browser (MFA, SSO, WebAuthn, anti-automation checks) may fail. Start AutoAi with -shared-browser-headed (env ARTEX_BROWSER_HEADED=true) and a DISPLAY/X server to use headed mode.",
            )}
          </span>
        </div>
      )}

      {status.enabled && status.captcha && (
        <div className="flex flex-wrap items-center gap-2 rounded-lg border border-amber-500/50 bg-amber-500/10 px-3 py-2 text-sm">
          <ShieldAlertIcon className="size-4 text-amber-600 dark:text-amber-400" />
          <span>
            {id
              ? t("Human check on this page: {kind}. Take over to deal with it.", { kind: status.captcha.kind })
              : t("Human check on this page: {kind}. The agent's page actions wait until you deal with it.", {
                  kind: status.captcha.kind,
                })}
          </span>
          {!status.operator && (
            <Button size="sm" className="ms-auto h-7" disabled={busy} onClick={() => void control("take")}>
              <HandIcon className="size-3.5" />
              {t("Take over")}
            </Button>
          )}
        </div>
      )}

      {status.enabled && (
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="icon"
            variant="outline"
            className="size-8"
            aria-label={t("Back")}
            title={t("Back")}
            disabled={locked}
            onClick={() => void control("back")}
          >
            <ArrowLeftIcon className="size-4" />
          </Button>
          <Button
            size="icon"
            variant="outline"
            className="size-8"
            aria-label={t("Forward")}
            title={t("Forward")}
            disabled={locked}
            onClick={() => void control("forward")}
          >
            <ArrowRightIcon className="size-4" />
          </Button>
          <Button
            size="icon"
            variant="outline"
            className="size-8"
            aria-label={t("Reload")}
            title={t("Reload")}
            disabled={locked}
            onClick={() => void control("reload")}
          >
            <RotateCwIcon className="size-4" />
          </Button>
          <form className="min-w-56 flex-1" onSubmit={submitAddress}>
            <Input
              className="h-8 font-mono text-xs"
              value={address}
              aria-label={t("Address")}
              placeholder={t("Address")}
              disabled={!status.running || other !== ""}
              onFocus={() => dispatch({ type: "addressChanged", patch: { editing: true } })}
              onBlur={() => dispatch({ type: "addressChanged", patch: { editing: false } })}
              onChange={(e) => dispatch({ type: "addressChanged", patch: { value: e.target.value } })}
            />
          </form>
          {status.tabs.length > 0 && (
            <Select
              value={status.viewed}
              disabled={other !== ""}
              onValueChange={(v) => v && void control("select_tab", v)}
            >
              <SelectTrigger className="h-8 w-56 text-xs" aria-label={t("Tab")}>
                <SelectValue placeholder={t("Tab")} />
              </SelectTrigger>
              <SelectContent>
                {status.tabs.map((tab) => (
                  <SelectItem key={tab.id} value={tab.id} className="text-xs">
                    {tabLabel(tab)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          )}
          <Button
            size="icon"
            variant="outline"
            className="size-8"
            aria-label={t("New tab")}
            title={t("New tab")}
            disabled={locked}
            onClick={() => void control("new_tab", "")}
          >
            <PlusIcon className="size-4" />
          </Button>
          <Button
            size="icon"
            variant="outline"
            className="size-8"
            aria-label={t("Close tab")}
            title={t("Close tab")}
            disabled={locked || !status.viewed}
            onClick={() => void control("close_tab")}
          >
            <XIcon className="size-4" />
          </Button>
          {status.running &&
            (mine ? (
              <Button size="sm" className="h-8" disabled={busy} onClick={() => void handBack()}>
                {busy ? <Loader2Icon className="size-3.5 animate-spin" /> : <UndoIcon className="size-3.5" />}
                {t("Hand back")}
              </Button>
            ) : (
              <Button
                size="sm"
                variant="outline"
                className="h-8"
                disabled={locked}
                onClick={() => void control("take")}
              >
                <HandIcon className="size-3.5" />
                {t("Take over")}
              </Button>
            ))}
        </div>
      )}

      {error && <div className="text-sm text-red-600 dark:text-red-400">{error}</div>}

      {offer && (
        <SaveSignIn
          offer={offer}
          onSave={(signIn) => api.browserSaveSignIn(id, signIn)}
          onHandBack={() => {
            setOffer(null);
            void control("release");
          }}
          onClose={() => setOffer(null)}
        />
      )}

      {status.enabled && (
        <div
          ref={viewRef}
          // biome-ignore lint/a11y/noNoninteractiveTabindex: the live view receives keyboard input for the remote page.
          tabIndex={0}
          role="application"
          aria-label={t("Browser")}
          className={cn(
            "relative overflow-hidden rounded-lg border bg-muted/30 outline-none",
            mine ? "ring-2 ring-amber-500/70" : "focus:ring-2 focus:ring-ring",
          )}
          onKeyDown={onKey("keyDown")}
          onKeyUp={onKey("keyUp")}
          onPaste={onPaste}
          onContextMenu={(e) => e.preventDefault()}
        >
          {status.running && frame ? (
            // biome-ignore lint/performance/noImgElement: a live JPEG stream, not a static asset.
            <img
              ref={imgRef}
              alt={t("Browser")}
              src={`data:image/jpeg;base64,${frame}`}
              draggable={false}
              className="block h-auto w-full select-none"
              style={{ aspectRatio: `auto ${status.width} / ${status.height}` }} // auto: the picture's own shape
              onMouseDown={onMouseDown}
              onMouseUp={onMouseUp}
              onMouseMove={onMouseMove}
              onWheel={onWheel}
            />
          ) : (
            <div
              className="flex w-full flex-col items-center justify-center gap-3 p-8 text-center text-sm text-muted-foreground"
              style={{ aspectRatio: `${status.width} / ${status.height}` }}
            >
              <GlobeIcon className="size-10 opacity-40" />
              {placeholder}
            </div>
          )}
        </div>
      )}

      {status.enabled && status.running && !other && (
        <p className="text-muted-foreground text-xs">
          {mine
            ? t("Click and type in the view. Agent browser tools are paused until you press Hand back.")
            : t("Clicking or typing in the view takes control from the agent.")}
        </p>
      )}
    </div>
  );
}
