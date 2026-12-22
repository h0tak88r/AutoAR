"use client";

import { type ReactNode, useEffect, useState } from "react";

import { usePathname } from "next/navigation";

import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";
import { useCompanyStore } from "@/stores/company/company-store";

import { AdminGate } from "./admin-gate";
import { MoreMenu } from "./more-menu";
import { SearchDialog } from "./sidebar/search-dialog";
import { TargetGatePostureBanner } from "./target-gate-posture-banner";

// Task detail pages stay as-is: they bring their own header/Tabs and padding, so no extra global header or padding is stacked here.
function isFullBleed(pathname: string) {
  const p = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  // Static export enables trailingSlash, so the list page's own pathname is "/function/tasks/",
  // strip the trailing slash before the prefix test, or the list page would be mistaken for a detail page and lose the global header.
  const normalized = p.replace(/\/+$/, "");
  return normalized.startsWith("/function/tasks/");
}

// CompanyFilterNotice stands in for the sidebar's company switcher inside AutoAR:
// a company picked earlier still narrows the lists, and must stay visible and removable.
function CompanyFilterNotice() {
  const companyId = useCompanyStore((s) => s.companyId);
  const companyName = useCompanyStore((s) => s.companyName);
  const setCompany = useCompanyStore((s) => s.setCompany);
  if (companyId === null) return null;
  return (
    <div className="flex shrink-0 items-center justify-center gap-2 border-b bg-muted/50 px-4 py-1 text-xs">
      {t("Showing only {name}", { name: companyName || `#${companyId}` })}
      <button type="button" className="font-medium underline underline-offset-2" onClick={() => setCompany(null)}>
        {t("Show all companies")}
      </button>
    </div>
  );
}

export function MainContent({ children, framed }: { children: ReactNode; framed: boolean }) {
  const pathname = usePathname();
  // Set when the server started with agent isolation degraded (server/isolation.go): the self-test failure.
  const [degraded, setDegraded] = useState<string | null>(null);

  useEffect(() => {
    api
      .health()
      .then((h) => {
        setDegraded(h.isolation?.mode === "degraded" ? (h.isolation.reason ?? "") : null);
      })
      .catch(() => undefined);
  }, []);

  // Not dismissible: it stays as long as the server runs without agent isolation.
  const isolationBanner =
    degraded !== null ? (
      <div
        role="alert"
        title={degraded}
        className="flex shrink-0 items-center justify-center gap-2 border-b border-destructive/40 bg-destructive/10 px-4 py-1 text-destructive text-xs"
      >
        {t(
          "Agent isolation is degraded: agent shells, tools and file tools run with the server's identity and may read its keys, config and database credentials.",
        )}
      </div>
    ) : null;

  const notices = (
    <>
      {isolationBanner}
      <TargetGatePostureBanner />
      {framed && <CompanyFilterNotice />}
    </>
  );
  // Inside AutoAR its menu and top bar are on screen, so ours is one thin row with
  // the pages its menu leaves out. The page search still opens with ⌘J / Ctrl+J.
  const framedBar = framed && (
    <header className="flex h-9 shrink-0 items-center justify-end border-b px-4 lg:px-6">
      <MoreMenu />
      <SearchDialog trigger={false} />
    </header>
  );

  if (isFullBleed(pathname)) {
    return (
      <>
        {framedBar}
        {notices}
        {children}
      </>
    );
  }

  return (
    <>
      {framedBar}
      {notices}
      {!framed && (
        <header
          className={cn(
            "flex h-12 shrink-0 items-center gap-2 border-b transition-[width,height] ease-linear group-has-data-[collapsible=icon]/sidebar-wrapper:h-12",
            "[html[data-navbar-style=sticky]_&]:sticky [html[data-navbar-style=sticky]_&]:top-0 [html[data-navbar-style=sticky]_&]:z-50 [html[data-navbar-style=sticky]_&]:overflow-hidden [html[data-navbar-style=sticky]_&]:rounded-t-[inherit] [html[data-navbar-style=sticky]_&]:bg-background/50 [html[data-navbar-style=sticky]_&]:backdrop-blur-md",
          )}
        >
          <div className="flex w-full items-center justify-between px-4 lg:px-6">
            <div className="flex items-center gap-1 lg:gap-2">
              <SidebarTrigger className="-ml-1" />
              <Separator
                orientation="vertical"
                className="mx-2 data-[orientation=vertical]:h-4 data-[orientation=vertical]:self-center"
              />
              <SearchDialog />
            </div>
          </div>
        </header>
      )}
      <div className="min-h-0 min-w-0 flex-1 overflow-x-hidden p-4 has-data-[content-padding=false]:p-0 md:p-6 md:has-data-[content-padding=false]:p-0">
        <AdminGate>{children}</AdminGate>
      </div>
    </>
  );
}
