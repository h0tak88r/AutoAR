import type { ReactNode } from "react";

import type { Metadata } from "next";

import { AppDirectionProvider } from "@/components/app-direction-provider";
import { AutoarBridge } from "@/components/autoar-bridge";
import { QueryProvider } from "@/components/query-provider";
import { Toaster } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { APP_CONFIG } from "@/config/app-config";
import { fontVars } from "@/lib/fonts/registry";
import { PREFERENCE_DEFAULTS } from "@/lib/preferences/preferences-config";
import { ThemeBootScript } from "@/scripts/theme-boot";
import { PreferencesStoreProvider } from "@/stores/preferences/preferences-provider";

import "./globals.css";

export const metadata: Metadata = {
  description: APP_CONFIG.meta.description,
};

export default function RootLayout({ children }: Readonly<{ children: ReactNode }>) {
  const { content_layout, navbar_style, sidebar_variant, sidebar_collapsible, font } = PREFERENCE_DEFAULTS;
  return (
    <html
      lang="en"
      dir="ltr"
      className={fontVars}
      data-theme="light"
      data-content-layout={content_layout}
      data-navbar-style={navbar_style}
      data-sidebar-variant={sidebar_variant}
      data-sidebar-collapsible={sidebar_collapsible}
      data-font={font}
      suppressHydrationWarning
    >
      <head>
        {/* Applies theme and layout preferences on load to avoid flicker and unnecessary server rerenders. */}
        <ThemeBootScript />
      </head>
      <body className="min-h-screen antialiased">
        <AppDirectionProvider>
          <QueryProvider>
            <TooltipProvider>
              <PreferencesStoreProvider contentLayout={content_layout} navbarStyle={navbar_style} font={font}>
                <AutoarBridge />
                {children}
                {/* At the bottom right a message covers the buttons that send and pause. */}
                <Toaster position="top-center" />
              </PreferencesStoreProvider>
            </TooltipProvider>
          </QueryProvider>
        </AppDirectionProvider>
      </body>
    </html>
  );
}
