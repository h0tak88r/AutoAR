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
import { applyTheme, readStoredTheme, subscribeToTheme } from "@/lib/preferences/theme";

import { createPreferencesStore, type PreferencesState } from "./preferences-store";

const PreferencesStoreContext = createContext<StoreApi<PreferencesState> | null>(null);

const FONT_VALUES = Object.keys(fontRegistry) as FontKey[];

function readDomState(initial: PreferencesState) {
  const root = document.documentElement;
  return {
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
  font,
  contentLayout,
  navbarStyle,
}: {
  children: React.ReactNode;
  font: PreferencesState["font"];
  contentLayout: PreferencesState["contentLayout"];
  navbarStyle: PreferencesState["navbarStyle"];
}) => {
  const [store] = useState<StoreApi<PreferencesState>>(() =>
    createPreferencesStore({
      font,
      contentLayout,
      navbarStyle,
    }),
  );

  useEffect(() => {
    const theme = readStoredTheme();
    applyTheme(theme);
    store.setState({ ...readDomState(store.getState()), theme, isSynced: true });

    const unsubscribeStore = store.subscribe((s, p) => {
      if (s.theme !== p.theme) applyTheme(s.theme);
    });
    const unsubscribeTheme = subscribeToTheme((next) => store.setState({ theme: next }));

    return () => {
      unsubscribeTheme();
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
