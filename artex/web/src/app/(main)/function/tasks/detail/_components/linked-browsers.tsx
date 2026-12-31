"use client";

import * as React from "react";

import { ChevronRightIcon, DownloadIcon, LinkIcon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import { setVisibleInterval } from "@/lib/polling";
import type { BrowserHunt, BrowserLink } from "@/lib/types";

// useLinkedBrowsers keeps the list of a hunt's browsers fresh. connect waits for one more,
// and waiting is false again once it is there.
function useLinkedBrowsers(hunt: BrowserHunt) {
  const [links, setLinks] = React.useState<BrowserLink[] | null>(null);
  const [error, setError] = React.useState("");
  // While it waits: the links from before, to tell the new one from them.
  const [before, setBefore] = React.useState<BrowserLink["id"][] | null>(null);
  const waiting = before !== null;

  const load = React.useCallback(
    () =>
      api
        .browserLinks(hunt)
        .then((next) => {
          setLinks(next);
          setError("");
        })
        .catch((e) => setError((e as Error).message)),
    [hunt],
  );

  React.useEffect(() => {
    void load();
    return setVisibleInterval(load, waiting ? 3000 : 15000);
  }, [load, waiting]);

  const arrived = before && links?.find((link) => link.connected && !before.includes(link.id));
  React.useEffect(() => {
    if (!arrived) return;
    setBefore(null);
    toast.success(t("{name} is linked", { name: arrived.name }));
  }, [arrived]);

  async function disconnect(id: BrowserLink["id"]) {
    try {
      await api.deleteBrowserLink(id);
      await load();
    } catch (e) {
      toast.error((e as Error).message); // the next poll clears the error line
    }
  }

  return {
    links,
    error,
    waiting,
    connect: () => setBefore(links?.map((l) => l.id) ?? []),
    cancel: () => setBefore(null),
    disconnect,
  };
}

// NewHuntBrowsers links a browser to the hunt its person is about to start on a program. The
// code is shown in the form itself, and the hunt has the browser from its first second.
export function NewHuntBrowsers({ platform, handle }: { platform: string; handle: string }) {
  const hunt = React.useMemo(() => ({ platform, handle }), [platform, handle]);
  const { links, error, waiting, connect, cancel, disconnect } = useLinkedBrowsers(hunt);
  return (
    <div className="grid gap-3">
      {error ? (
        <p className="text-destructive text-xs" role="alert">
          {error}
        </p>
      ) : null}
      {links?.length ? (
        <div className="flex flex-col divide-y">
          {links.map((link) => (
            <LinkRow key={link.id} link={link} onDisconnect={() => void disconnect(link.id)} />
          ))}
        </div>
      ) : null}
      {waiting ? (
        <div className="grid gap-4 rounded-lg bg-muted/40 p-3">
          <ConnectSteps hunt={hunt} />
          <div className="flex items-center gap-2 text-muted-foreground text-xs" role="status">
            <Spinner className="size-3.5" />
            {t("Waiting for the extension…")}
            <Button type="button" size="sm" variant="ghost" className="ms-auto" onClick={cancel}>
              {t("Cancel")}
            </Button>
          </div>
        </div>
      ) : (
        <Button type="button" size="sm" variant="outline" className="w-fit" disabled={!links} onClick={connect}>
          <LinkIcon /> {links?.length ? t("Connect another browser") : t("Connect browser")}
        </Button>
      )}
    </div>
  );
}

// LinkedBrowsers shows the browsers that keep the hunt signed in through AutoAR's extension:
// which sites and since when, never a cookie. over means that the hunt takes no new one.
export function LinkedBrowsers({ taskId, over }: { taskId: string; over: boolean }) {
  const hunt = React.useMemo(() => ({ task: taskId }), [taskId]);
  const { links, error, waiting, connect, cancel, disconnect } = useLinkedBrowsers(hunt);

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("Linked browsers")}</CardTitle>
        <CardDescription>
          {t(
            "Your own browser lends its sign-ins to the agents, so its cookies are sent to the AI models. One browser profile is one account.",
          )}
        </CardDescription>
        {!over && (
          <CardAction>
            <Button size="sm" variant="outline" disabled={!links} onClick={connect}>
              <LinkIcon /> {t("Connect browser")}
            </Button>
          </CardAction>
        )}
      </CardHeader>
      <CardContent className="flex flex-col gap-2">
        {error ? <p className="text-destructive text-sm">{error}</p> : null}
        {links === null ? (
          !error && <Skeleton className="h-12 w-full" />
        ) : links.length === 0 ? (
          <p className="text-muted-foreground text-sm">{t("No browser is linked.")}</p>
        ) : (
          <div className="flex flex-col divide-y">
            {links.map((link) => (
              <LinkRow key={link.id} link={link} onDisconnect={() => void disconnect(link.id)} />
            ))}
          </div>
        )}
      </CardContent>
      <Dialog open={waiting} onOpenChange={(open) => !open && cancel()}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t("Connect browser")}</DialogTitle>
            <DialogDescription>
              {t("For Chrome, Brave, Edge and other browsers built on Chromium. This window closes when it is linked.")}
            </DialogDescription>
          </DialogHeader>
          <ConnectSteps hunt={hunt} />
        </DialogContent>
      </Dialog>
    </Card>
  );
}

function LinkRow({ link, onDisconnect }: { link: BrowserLink; onDisconnect: () => void }) {
  return (
    <div className="flex flex-col gap-1.5 py-2.5">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <span className="font-medium text-sm [overflow-wrap:anywhere]">{link.name}</span>
        <span className="text-muted-foreground text-sm">{link.browser}</span>
        {!link.connected && <Badge variant="outline">{t("Not connected")}</Badge>}
        {link.lent && <Badge variant="secondary">{t("The AutoAi run uses this browser")}</Badge>}
        <div className="ms-auto flex items-center gap-2">
          <span className="text-muted-foreground text-xs tabular-nums">
            {t("Last seen {time}", { time: formatShortDateTime(link.last_seen, { seconds: false, empty: "—" }) })}
          </span>
          <AlertDialog>
            <AlertDialogTrigger asChild>
              <Button size="sm" variant="ghost">
                {t("Disconnect")}
              </Button>
            </AlertDialogTrigger>
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle className="[overflow-wrap:anywhere]">
                  {t('Disconnect "{name}"?', { name: link.name })}
                </AlertDialogTitle>
                <AlertDialogDescription>
                  {t("The sign-ins that it sent are deleted at once. To link it again you need a new code.")}
                </AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
                <AlertDialogAction variant="destructive" onClick={onDisconnect}>
                  {t("Disconnect")}
                </AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>
        </div>
      </div>
      {link.sites.length === 0 ? (
        <p className="text-muted-foreground text-xs">
          {t("No sign-in yet. Open the site in that browser and switch on Keep signed in.")}
        </p>
      ) : (
        link.sites.map((site) => (
          <div key={site.host} className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
            <code className="[overflow-wrap:anywhere]">{site.host}</code>
            <span className="text-muted-foreground tabular-nums">
              {site.cookies === 1 ? t("1 cookie") : t("{count} cookies", { count: site.cookies })}
            </span>
            {site.authorization && <Badge variant="secondary">Authorization</Badge>}
            <span className="ms-auto text-muted-foreground tabular-nums">
              {formatShortDateTime(site.updated_at, { seconds: false })}
            </span>
          </div>
        ))
      )}
    </div>
  );
}

// ConnectSteps lives as long as it is shown, and its code with it.
function ConnectSteps({ hunt }: { hunt: BrowserHunt }) {
  const [code, setCode] = React.useState<{ code: string; expires_at: string } | null>(null);
  const [error, setError] = React.useState("");
  const [now, setNow] = React.useState(() => Date.now());

  // A new code voids the one before, so only the answer to the last request counts.
  const request = React.useRef(0);
  const newCode = React.useCallback(() => {
    const id = ++request.current;
    setCode(null);
    setError("");
    api
      .newBrowserLinkCode(hunt)
      .then((next) => {
        if (id !== request.current) return;
        setCode(next);
        setNow(Date.now());
      })
      .catch((e) => id === request.current && setError((e as Error).message));
  }, [hunt]);

  React.useEffect(() => {
    newCode();
    const clock = setInterval(() => setNow(Date.now()), 5000);
    return () => clearInterval(clock);
  }, [newCode]);

  const minutes = code ? Math.ceil((Date.parse(code.expires_at) - now) / 60_000) : 0;

  return (
    <ol className="list-decimal space-y-5 ps-5 text-sm">
      <li className="space-y-2">
        <p>{t("Download the extension, if that browser does not have it yet.")}</p>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => api.downloadBrowserLink().catch((e) => toast.error((e as Error).message))}
        >
          <DownloadIcon /> {t("Download")}
        </Button>
        <Collapsible>
          <CollapsibleTrigger
            type="button"
            className="group flex items-center gap-1 text-muted-foreground text-xs hover:text-foreground"
          >
            <ChevronRightIcon className="size-3.5 transition-transform group-data-[state=open]:rotate-90 rtl:rotate-180" />
            {t("How to install")}
          </CollapsibleTrigger>
          <CollapsibleContent>
            <ul className="list-disc space-y-1 ps-5 pt-2 text-muted-foreground text-xs">
              <li>{t("Unzip the file into a folder that stays: the browser reads it from there.")}</li>
              <li>
                {t("Open chrome://extensions, turn on Developer mode, press Load unpacked and choose the folder.")}
              </li>
            </ul>
          </CollapsibleContent>
        </Collapsible>
      </li>
      <li className="space-y-2">
        <p>{t("Press the extension's icon in that browser, enter this code and give the account a name.")}</p>
        {error ? (
          <p className="text-destructive" role="alert">
            {error}
          </p>
        ) : !code ? (
          <Skeleton className="h-9 w-56" />
        ) : minutes > 0 ? (
          <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
            <code dir="ltr" className="font-semibold text-2xl tracking-widest">
              {code.code}
            </code>
            <CopyButton text={code.code} />
            <span className="text-muted-foreground text-xs">{t("One use, {count} min left", { count: minutes })}</span>
          </div>
        ) : (
          <div className="flex flex-wrap items-center gap-3">
            <span className="text-muted-foreground">{t("This code has run out.")}</span>
            <Button type="button" size="sm" variant="outline" onClick={newCode}>
              {t("New code")}
            </Button>
          </div>
        )}
      </li>
    </ol>
  );
}
