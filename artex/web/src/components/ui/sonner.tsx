"use client"

import { Toaster as Sonner, type ToasterProps } from "sonner"
import { CircleCheckIcon, InfoIcon, TriangleAlertIcon, OctagonXIcon, Loader2Icon } from "lucide-react"

import { t } from "@/i18n"
import { usePreferencesStore } from "@/stores/preferences/preferences-provider"

const Toaster = ({ toastOptions, ...props }: ToasterProps) => {
  const theme = usePreferencesStore((s) => (s.theme === "light" ? "light" : "dark"))
  // Match Sonner’s server label until the preferences provider has mounted.
  const isSynced = usePreferencesStore((s) => s.isSynced)

  return (
    <Sonner
      theme={theme}
      containerAriaLabel={isSynced ? t("Notifications") : undefined}
      className="toaster group"
      icons={{
        success: (
          <CircleCheckIcon className="size-4" />
        ),
        info: (
          <InfoIcon className="size-4" />
        ),
        warning: (
          <TriangleAlertIcon className="size-4" />
        ),
        error: (
          <OctagonXIcon className="size-4" />
        ),
        loading: (
          <Loader2Icon className="size-4 animate-spin" />
        ),
      }}
      style={
        {
          "--normal-bg": "var(--popover)",
          "--normal-text": "var(--popover-foreground)",
          "--normal-border": "var(--border)",
          "--border-radius": "var(--radius)",
        } as React.CSSProperties
      }
      toastOptions={{
        classNames: {
          toast: "cn-toast",
        },
        closeButtonAriaLabel: t("Close"),
        ...toastOptions,
      }}
      {...props}
    />
  )
}

export { Toaster }
