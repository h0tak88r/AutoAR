"use client";

import { Suspense, useEffect } from "react";

import Link from "next/link";
import { usePathname, useSearchParams } from "next/navigation";

import { ArrowLeft } from "lucide-react";
import { useShallow } from "zustand/react/shallow";

import { EngineCredit } from "@/components/engine-credit";
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from "@/components/ui/sidebar";
import { APP_CONFIG } from "@/config/app-config";
import { useCurrentUser } from "@/hooks/use-current-user";
import { t } from "@/i18n";
import { AUTOAR_HOME } from "@/lib/base-path";
import { canOpen } from "@/lib/roles";
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

import { CompanySwitcher } from "./company-switcher";
import { NavMain } from "./nav-main";
import { NavUser } from "./nav-user";

// Reading search parameters needs a Suspense boundary during static export.
export function AppSidebar(props: React.ComponentProps<typeof Sidebar>) {
  return (
    <Suspense fallback={null}>
      <AppSidebarInner {...props} />
    </Suspense>
  );
}

function AppSidebarInner(props: React.ComponentProps<typeof Sidebar>) {
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const { setOpenMobile } = useSidebar();
  // The shared layout keeps the sheet mounted even when only the conversation changes.
  useEffect(() => {
    if (pathname && searchParams) setOpenMobile(false);
  }, [pathname, searchParams, setOpenMobile]);

  const { username, role } = useCurrentUser();
  const items = sidebarItems
    .map((group) => ({ ...group, items: group.items.filter((item) => item.subItems || canOpen(item.url, role)) }))
    .filter((group) => group.items.length > 0);
  const { sidebarVariant, sidebarCollapsible, isSynced } = usePreferencesStore(
    useShallow((s) => ({
      sidebarVariant: s.sidebarVariant,
      sidebarCollapsible: s.sidebarCollapsible,
      isSynced: s.isSynced,
    })),
  );

  const variant = isSynced ? sidebarVariant : props.variant;
  const collapsible = isSynced ? sidebarCollapsible : props.collapsible;

  return (
    <Sidebar {...props} variant={variant} collapsible={collapsible}>
      <SidebarHeader>
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton asChild>
              <Link prefetch={false} href="/function/tasks">
                <span
                  aria-hidden="true"
                  className="flex size-4 shrink-0 items-center justify-center rounded-sm bg-linear-135 from-sidebar-primary to-chart-2 font-bold font-mono text-[7px] text-sidebar-primary-foreground tracking-tighter"
                >
                  88
                </span>
                <span className="font-semibold text-base">{APP_CONFIG.name}</span>
              </Link>
            </SidebarMenuButton>
          </SidebarMenuItem>
          <SidebarMenuItem>
            <SidebarMenuButton asChild tooltip={t("Back to AutoAR")}>
              <a href={AUTOAR_HOME}>
                <ArrowLeft />
                <span>{t("Back to AutoAR")}</span>
              </a>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
        <CompanySwitcher />
      </SidebarHeader>
      <SidebarContent>
        <NavMain items={items} />
      </SidebarContent>
      <SidebarFooter>
        <NavUser username={username} role={role} />
        <EngineCredit className="px-2 pb-1 text-[10px] group-data-[collapsible=icon]:hidden" />
      </SidebarFooter>
    </Sidebar>
  );
}
