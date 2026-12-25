"use client";

import * as React from "react";

import { EllipsisVertical, Moon, MoonStar, Settings, Sun, UserRound } from "lucide-react";

import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  focusSidebarTrigger,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from "@/components/ui/sidebar";
import { t } from "@/i18n";
import { parseTheme, saveTheme, THEME_OPTIONS } from "@/lib/preferences/theme";
import type { UserRole } from "@/lib/types";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

import { LayoutControls } from "./layout-controls";

const THEME_ICONS = { light: Sun, graphite: Moon, midnight: MoonStar } as const;

export function NavUser({ username, role }: { readonly username: string; readonly role: UserRole | undefined }) {
  const { isMobile } = useSidebar();
  const [prefsOpen, setPrefsOpen] = React.useState(false);
  // Set by the Preferences item. The panel opens only once the menu has closed
  // (onCloseAutoFocus): opened earlier, the menu's own closing click and focus
  // return count as an interaction outside the panel and close it again.
  const openingPrefs = React.useRef(false);
  const profileButton = React.useRef<HTMLButtonElement>(null);
  const theme = usePreferencesStore((s) => s.theme);
  const setTheme = usePreferencesStore((s) => s.setTheme);
  const name = username || t("Loading…");
  const roleLabel = role === "member" ? t("Member") : role && t("Admin");

  function handleTheme(value: string) {
    const next = parseTheme(value);
    setTheme(next);
    saveTheme(next);
  }

  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <DropdownMenu>
          <LayoutControls open={prefsOpen} onOpenChange={setPrefsOpen} side={isMobile ? "top" : "right"}>
            <DropdownMenuTrigger ref={profileButton} asChild>
              <SidebarMenuButton
                size="lg"
                className="data-[state=open]:bg-sidebar-accent data-[state=open]:text-sidebar-accent-foreground"
              >
                <Avatar className="h-8 w-8 rounded-lg grayscale">
                  <AvatarFallback className="rounded-lg">
                    <UserRound className="size-4" />
                  </AvatarFallback>
                </Avatar>
                <div className="grid flex-1 text-start text-sm leading-tight">
                  <span className="truncate font-medium">{name}</span>
                  <span className="truncate text-muted-foreground text-xs">{roleLabel}</span>
                </div>
                <EllipsisVertical className="ms-auto size-4" />
              </SidebarMenuButton>
            </DropdownMenuTrigger>
          </LayoutControls>
          <DropdownMenuContent
            className="w-(--radix-dropdown-menu-trigger-width) min-w-56 rounded-lg"
            side={isMobile ? "bottom" : "right"}
            align="end"
            sideOffset={4}
            onCloseAutoFocus={(e) => {
              if (openingPrefs.current) {
                e.preventDefault();
                openingPrefs.current = false;
                setPrefsOpen(true);
              } else if (profileButton.current?.closest("[inert]")) {
                e.preventDefault();
                focusSidebarTrigger(profileButton.current);
              }
            }}
          >
            <DropdownMenuLabel className="p-0 font-normal">
              <div className="flex items-center gap-2 px-1 py-1.5 text-start text-sm">
                <Avatar className="h-8 w-8 rounded-lg">
                  <AvatarFallback className="rounded-lg">
                    <UserRound className="size-4" />
                  </AvatarFallback>
                </Avatar>
                <div className="grid flex-1 text-start text-sm leading-tight">
                  <span className="truncate font-medium">{name}</span>
                  <span className="truncate text-muted-foreground text-xs">{roleLabel}</span>
                </div>
              </div>
            </DropdownMenuLabel>
            <DropdownMenuSeparator />
            <DropdownMenuItem
              onSelect={() => {
                openingPrefs.current = true;
              }}
            >
              <Settings />
              {t("Preferences")}
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuLabel className="text-muted-foreground text-xs">{t("Theme")}</DropdownMenuLabel>
            <DropdownMenuRadioGroup value={theme} onValueChange={handleTheme}>
              {THEME_OPTIONS.map(({ value, label }) => {
                const Icon = THEME_ICONS[value];
                return (
                  <DropdownMenuRadioItem key={value} value={value}>
                    <Icon />
                    {label}
                  </DropdownMenuRadioItem>
                );
              })}
            </DropdownMenuRadioGroup>
          </DropdownMenuContent>
        </DropdownMenu>
      </SidebarMenuItem>
    </SidebarMenu>
  );
}
