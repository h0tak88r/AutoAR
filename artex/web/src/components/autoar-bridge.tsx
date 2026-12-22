"use client";

import { Suspense, useEffect } from "react";

import { usePathname, useRouter, useSearchParams } from "next/navigation";

import { ConfirmDelete } from "@/components/autoar-confirm-delete";
import { APP_CONFIG } from "@/config/app-config";
import { appPath, isFramed, NAVIGATE_MESSAGE, ROUTE_MESSAGE, routePath } from "@/lib/autoar";
import { withBasePath } from "@/lib/base-path";
import { pageTitle } from "@/lib/page-title";

// AutoarBridge sets the page title and, while AutoAR shows this app in a
// frame, reports every route change to it and follows its navigate messages.
// The question before a delete is here too: it is one for all pages.
export function AutoarBridge() {
  return (
    <>
      <Suspense fallback={<title>{APP_CONFIG.name}</title>}>
        <Bridge />
      </Suspense>
      <ConfirmDelete />
    </>
  );
}

function Bridge() {
  const pathname = usePathname();
  const search = useSearchParams().toString();
  const router = useRouter();

  const title = pageTitle(pathname, search) || APP_CONFIG.name;

  useEffect(() => {
    // "/" only forwards to the task list.
    if (pathname === "/" || !isFramed()) return;
    window.parent.postMessage(
      { type: ROUTE_MESSAGE, path: routePath(pathname, search), title },
      window.location.origin,
    );
  }, [pathname, search, title]);

  useEffect(() => {
    if (!isFramed()) return;
    const onMessage = (event: MessageEvent) => {
      if (event.origin !== window.location.origin || event.source !== window.parent) return;
      const data = event.data as { type?: unknown; path?: unknown } | null;
      if (data?.type !== NAVIGATE_MESSAGE) return;
      const path = appPath(data.path);
      if (!path) return;
      const target = new URL(path, window.location.origin);
      const here = window.location;
      const samePage = withBasePath(routePath(target.pathname, "")) === routePath(here.pathname, "");
      if (samePage && target.search === here.search && target.hash === here.hash) return;
      // replace: AutoAR already added its own history entry for this move, and a
      // second one here would make the Back button need two presses.
      router.replace(path);
    };
    window.addEventListener("message", onMessage);
    return () => window.removeEventListener("message", onMessage);
  }, [router]);

  // Rendered here and not in the layout's metadata: Next would put that title back after each navigation.
  return <title>{title === APP_CONFIG.name ? title : `${title} · ${APP_CONFIG.name}`}</title>;
}
