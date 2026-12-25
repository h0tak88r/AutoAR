"use client";

import { type ComponentRef, type ReactNode, useEffect, useId, useRef, useState } from "react";

import { EngineCredit } from "@/components/engine-credit";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Popover, PopoverAnchor, PopoverContent } from "@/components/ui/popover";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { focusSidebarTrigger } from "@/components/ui/sidebar";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { type FontKey, fontOptions } from "@/lib/fonts/registry";
import type { ContentLayout, NavbarStyle, SidebarCollapsible, SidebarVariant } from "@/lib/preferences/layout";
import {
  applyContentLayout,
  applyFont,
  applyNavbarStyle,
  applySidebarCollapsible,
  applySidebarVariant,
} from "@/lib/preferences/layout-utils";
import { PREFERENCE_DEFAULTS } from "@/lib/preferences/preferences-config";
import { persistPreference } from "@/lib/preferences/preferences-storage";
import { saveTheme, THEME_OPTIONS, type Theme } from "@/lib/preferences/theme";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

import { LanguageSelect } from "./language-select";

// The preferences panel. It has no button of its own: the sidebar profile menu
// opens it and the profile button is its anchor (children).
export function LayoutControls({
  open,
  onOpenChange,
  side = "right",
  children,
}: {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly side?: "right" | "top";
  readonly children: ReactNode;
}) {
  const id = useId();
  // The profile button is an anchor, so Radix has no popover trigger to refocus on Escape.
  const restoreFocus = useRef(false);
  const profileButton = useRef<ComponentRef<typeof PopoverAnchor>>(null);
  const [version, setVersion] = useState("");
  useEffect(() => {
    if (!open || version) return;
    api
      .health()
      .then((h) => {
        const v = (h.version ?? "").replace(/^v(?=\d)/, "");
        // A local "dev" build still identifies its source revision when the Go
        // VCS stamp (or -X main.revision) is present.
        const commit = h.build?.commit ?? "";
        setVersion(v === "dev" && commit ? `${v} (${commit.slice(0, 7)})` : v);
      })
      .catch(() => setVersion(""));
  }, [open, version]);
  const theme = usePreferencesStore((s) => s.theme);
  const setTheme = usePreferencesStore((s) => s.setTheme);
  const contentLayout = usePreferencesStore((s) => s.contentLayout);
  const setContentLayout = usePreferencesStore((s) => s.setContentLayout);
  const navbarStyle = usePreferencesStore((s) => s.navbarStyle);
  const setNavbarStyle = usePreferencesStore((s) => s.setNavbarStyle);
  const variant = usePreferencesStore((s) => s.sidebarVariant);
  const setSidebarVariant = usePreferencesStore((s) => s.setSidebarVariant);
  const collapsible = usePreferencesStore((s) => s.sidebarCollapsible);
  const setSidebarCollapsible = usePreferencesStore((s) => s.setSidebarCollapsible);
  const font = usePreferencesStore((s) => s.font);
  const setFont = usePreferencesStore((s) => s.setFont);

  const onThemeChange = (next: Theme | "") => {
    if (!next) return;
    setTheme(next);
    saveTheme(next);
  };

  const onContentLayoutChange = (layout: ContentLayout | "") => {
    if (!layout) return;
    applyContentLayout(layout);
    setContentLayout(layout);
    void persistPreference("content_layout", layout);
  };

  const onNavbarStyleChange = (style: NavbarStyle | "") => {
    if (!style) return;
    applyNavbarStyle(style);
    setNavbarStyle(style);
    void persistPreference("navbar_style", style);
  };

  const onSidebarStyleChange = (value: SidebarVariant | "") => {
    if (!value) return;
    setSidebarVariant(value);
    applySidebarVariant(value);
    void persistPreference("sidebar_variant", value);
  };

  const onSidebarCollapseModeChange = (value: SidebarCollapsible | "") => {
    if (!value) return;
    setSidebarCollapsible(value);
    applySidebarCollapsible(value);
    void persistPreference("sidebar_collapsible", value);
  };

  const onFontChange = (value: FontKey | "") => {
    if (!value) return;
    applyFont(value);
    setFont(value);
    void persistPreference("font", value);
  };

  const handleRestore = () => {
    onContentLayoutChange(PREFERENCE_DEFAULTS.content_layout);
    onNavbarStyleChange(PREFERENCE_DEFAULTS.navbar_style);
    onSidebarStyleChange(PREFERENCE_DEFAULTS.sidebar_variant);
    onSidebarCollapseModeChange(PREFERENCE_DEFAULTS.sidebar_collapsible);
    onFontChange(PREFERENCE_DEFAULTS.font);
  };

  return (
    <Popover open={open} onOpenChange={onOpenChange}>
      <PopoverAnchor ref={profileButton} asChild>
        {children}
      </PopoverAnchor>
      <PopoverContent
        onEscapeKeyDown={() => {
          restoreFocus.current = true;
        }}
        onCloseAutoFocus={(event) => {
          if (!restoreFocus.current) return;
          restoreFocus.current = false;
          event.preventDefault();
          const button = profileButton.current;
          if (button?.closest("[inert]")) focusSidebarTrigger(button);
          else button?.focus();
        }}
        side={side}
        align="end"
        sideOffset={16}
        collisionPadding={8}
        className="max-h-(--radix-popover-content-available-height) max-w-(--radix-popover-content-available-width) overflow-y-auto"
        aria-labelledby={`${id}-title`}
        aria-describedby={`${id}-description`}
      >
        <div className="flex flex-col gap-5">
          <div className="space-y-1.5">
            <h4 id={`${id}-title`} className="font-medium text-sm leading-none">
              {t("Preferences")}
            </h4>
            <p id={`${id}-description`} className="text-muted-foreground text-xs">
              {t("Customize your dashboard layout preferences.")}
            </p>
          </div>
          <div className="space-y-3 **:data-[slot=toggle-group]:w-full **:data-[slot=toggle-group-item]:flex-1 **:data-[slot=toggle-group-item]:text-xs **:data-[slot=toggle-group-item]:aria-checked:bg-popover-foreground **:data-[slot=toggle-group-item]:aria-checked:text-popover">
            <div className="space-y-1">
              <Label htmlFor={`${id}-language`} className="font-medium text-xs">
                {t("Language")}
              </Label>
              <LanguageSelect id={`${id}-language`} />
            </div>

            <div className="space-y-1">
              <Label htmlFor={`${id}-font`} className="font-medium text-xs">
                {t("Fonts")}
              </Label>
              <Select value={font} onValueChange={onFontChange}>
                <SelectTrigger id={`${id}-font`} size="sm" className="w-full text-xs">
                  <SelectValue placeholder={t("Select font")} />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {fontOptions.map((font) => (
                      <SelectItem key={font.key} className="text-xs" value={font.key}>
                        {font.label}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-1">
              <div id={`${id}-mode`} className="select-none font-medium text-xs leading-none">
                {t("Theme")}
              </div>
              <ToggleGroup
                aria-labelledby={`${id}-mode`}
                size="sm"
                spacing={0}
                variant="outline"
                type="single"
                value={theme}
                onValueChange={onThemeChange}
              >
                {THEME_OPTIONS.map(({ value, label }) => (
                  <ToggleGroupItem key={value} value={value} aria-label={label}>
                    {label}
                  </ToggleGroupItem>
                ))}
              </ToggleGroup>
            </div>

            <div className="space-y-1">
              <div id={`${id}-layout`} className="select-none font-medium text-xs leading-none">
                {t("Page Layout")}
              </div>
              <ToggleGroup
                aria-labelledby={`${id}-layout`}
                size="sm"
                spacing={0}
                variant="outline"
                type="single"
                value={contentLayout}
                onValueChange={onContentLayoutChange}
              >
                <ToggleGroupItem value="centered" aria-label={t("Centered")}>
                  {t("Centered")}
                </ToggleGroupItem>
                <ToggleGroupItem value="full-width" aria-label={t("Full Width")}>
                  {t("Full Width")}
                </ToggleGroupItem>
              </ToggleGroup>
            </div>

            <div className="space-y-1">
              <div id={`${id}-navbar`} className="select-none font-medium text-xs leading-none">
                {t("Navbar Behavior")}
              </div>
              <ToggleGroup
                aria-labelledby={`${id}-navbar`}
                size="sm"
                spacing={0}
                variant="outline"
                type="single"
                value={navbarStyle}
                onValueChange={onNavbarStyleChange}
              >
                <ToggleGroupItem value="sticky" aria-label={t("Sticky")}>
                  {t("Sticky")}
                </ToggleGroupItem>
                <ToggleGroupItem value="scroll" aria-label={t("Scroll")}>
                  {t("Scroll")}
                </ToggleGroupItem>
              </ToggleGroup>
            </div>

            <div className="space-y-1">
              <div id={`${id}-sidebar`} className="select-none font-medium text-xs leading-none">
                {t("Sidebar Style")}
              </div>
              <ToggleGroup
                aria-labelledby={`${id}-sidebar`}
                size="sm"
                spacing={0}
                variant="outline"
                type="single"
                value={variant}
                onValueChange={onSidebarStyleChange}
              >
                <ToggleGroupItem value="inset" aria-label={t("Inset")}>
                  {t("Inset")}
                </ToggleGroupItem>
                <ToggleGroupItem value="sidebar" aria-label={t("Sidebar")}>
                  {t("Sidebar")}
                </ToggleGroupItem>
                <ToggleGroupItem value="floating" aria-label={t("Floating")}>
                  {t("Floating")}
                </ToggleGroupItem>
              </ToggleGroup>
            </div>

            <div className="space-y-1">
              <div id={`${id}-collapse`} className="select-none font-medium text-xs leading-none">
                {t("Sidebar Collapse Mode")}
              </div>
              <ToggleGroup
                aria-labelledby={`${id}-collapse`}
                size="sm"
                spacing={0}
                variant="outline"
                type="single"
                value={collapsible}
                onValueChange={onSidebarCollapseModeChange}
              >
                <ToggleGroupItem value="icon" aria-label={t("Icon")}>
                  {t("Icon")}
                </ToggleGroupItem>
                <ToggleGroupItem value="offcanvas" aria-label={t("OffCanvas")}>
                  {t("OffCanvas")}
                </ToggleGroupItem>
              </ToggleGroup>
            </div>

            <Button type="button" size="sm" variant="outline" className="w-full text-xs" onClick={handleRestore}>
              {t("Restore Defaults")}
            </Button>
          </div>
          <EngineCredit className="border-t pt-3 text-center" />
          {version && (
            <p className="text-center font-medium text-muted-foreground text-xs tabular-nums">
              {t("Version · {version}", { version })}
            </p>
          )}
        </div>
      </PopoverContent>
    </Popover>
  );
}
