"use client";

import { createContext, useContext, useEffect, useState } from "react";

import { type StoreApi, useStore } from "zustand";

import { type FontKey, fontRegistry } from "@/lib/fonts/registry";
import {
  CONTENT_LAYOUT_VALUES,
  NAVBAR_STYLE_VALUES,
  SIDEBAR_COLLAPSIBLE_VALUES,
  SIDEBAR_VARIANT_VALUES,
} from "@/lib/preferences/layout";
import { readPreferenceAttribute } from "@/lib/preferences/layout-utils";
import { THEME_MODE_VALUES, THEME_PRESET_VALUES } from "@/lib/preferences/theme";
import { applyThemeMode, subscribeToSystemTheme } from "@/lib/preferences/theme-utils";

import { createPreferencesStore, type PreferencesState } from "./preferences-store";

const PreferencesStoreContext = createContext<StoreApi<PreferencesState> | null>(null);

const FONT_VALUES = Object.keys(fontRegistry) as FontKey[];

function readDomState(initial: PreferencesState) {
  const root = document.documentElement;
  return {
    themeMode: readPreferenceAttribute(root, "data-theme-mode", THEME_MODE_VALUES, initial.themeMode),
    themePreset: readPreferenceAttribute(root, "data-theme-preset", THEME_PRESET_VALUES, initial.themePreset),
    font: readPreferenceAttribute(root, "data-font", FONT_VALUES, initial.font),
    contentLayout: readPreferenceAttribute(root, "data-content-layout", CONTENT_LAYOUT_VALUES, initial.contentLayout),
    navbarStyle: readPreferenceAttribute(root, "data-navbar-style", NAVBAR_STYLE_VALUES, initial.navbarStyle),
    sidebarVariant: readPreferenceAttribute(
      root,
      "data-sidebar-variant",
      SIDEBAR_VARIANT_VALUES,
      initial.sidebarVariant,
    ),
    sidebarCollapsible: readPreferenceAttribute(
      root,
      "data-sidebar-collapsible",
      SIDEBAR_COLLAPSIBLE_VALUES,
      initial.sidebarCollapsible,
    ),
  };
}

export const PreferencesStoreProvider = ({
  children,
  themeMode,
  themePreset,
  font,
  contentLayout,
  navbarStyle,
}: {
  children: React.ReactNode;
  themeMode: PreferencesState["themeMode"];
  themePreset: PreferencesState["themePreset"];
  font: PreferencesState["font"];
  contentLayout: PreferencesState["contentLayout"];
  navbarStyle: PreferencesState["navbarStyle"];
}) => {
  const [store] = useState<StoreApi<PreferencesState>>(() =>
    createPreferencesStore({
      themeMode,
      themePreset,
      font,
      contentLayout,
      navbarStyle,
    }),
  );

  useEffect(() => {
    const domState = readDomState(store.getState());
    store.setState({ ...domState, isSynced: true });
    let unsubscribeMedia: (() => void) | undefined;

    const applyFromMode = (mode: PreferencesState["themeMode"]) => {
      unsubscribeMedia?.();
      const resolved = applyThemeMode(mode);
      store.setState({ resolvedThemeMode: resolved });

      if (mode === "system") {
        unsubscribeMedia = subscribeToSystemTheme(() => {
          const next = applyThemeMode("system");
          store.setState({ resolvedThemeMode: next });
        });
      }
    };

    applyFromMode(domState.themeMode);

    const unsubscribeStore = store.subscribe((s, p) => {
      if (s.themeMode !== p.themeMode) applyFromMode(s.themeMode);
    });

    return () => {
      unsubscribeMedia?.();
      unsubscribeStore();
    };
  }, [store]);

  return <PreferencesStoreContext.Provider value={store}>{children}</PreferencesStoreContext.Provider>;
};

export const usePreferencesStore = <T,>(selector: (state: PreferencesState) => T): T => {
  const store = useContext(PreferencesStoreContext);
  if (!store) throw new Error("Missing PreferencesStoreProvider");
  return useStore(store, selector);
};
