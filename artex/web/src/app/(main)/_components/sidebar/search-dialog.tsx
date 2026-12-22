"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

import { Search } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  Command,
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from "@/components/ui/command";
import { useCurrentUser } from "@/hooks/use-current-user";
import { t } from "@/i18n";
import { withBasePath } from "@/lib/base-path";
import { canOpen } from "@/lib/roles";
import type { NavMainItem } from "@/navigation/sidebar/sidebar-items";
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";

type SearchItem = {
  id: string;
  group: string;
  label: string;
  url: string;
  icon?: NavMainItem["icon"];
  disabled?: boolean;
  newTab?: boolean;
};

const sidebarGroupLabels = new Set(sidebarItems.flatMap((group) => (group.label ? [group.label] : [])));

function getSubItemGroup(groupLabel: string | undefined, itemTitle: string) {
  return sidebarGroupLabels.has(itemTitle) ? (groupLabel ?? t("Other")) : itemTitle;
}

const searchItems: SearchItem[] = sidebarItems.flatMap((group) =>
  group.items.flatMap((item) => {
    if (item.subItems) {
      return item.subItems.map((sub) => ({
        id: sub.id,
        group: getSubItemGroup(group.label, item.title),
        label: sub.title,
        url: sub.url,
        icon: item.icon,
        disabled: sub.disabled,
        newTab: sub.newTab,
      }));
    }
    return [
      {
        id: item.id,
        group: group.label ?? t("Other"),
        label: item.title,
        url: item.url,
        icon: item.icon,
        disabled: item.disabled,
        newTab: item.newTab,
      },
    ];
  }),
);

function getAvailableItems(items: SearchItem[]) {
  return items.filter((item) => !item.disabled && !item.url.includes("coming-soon"));
}

function isSearchShortcut(e: KeyboardEvent) {
  return e.key === "j" && (e.metaKey || e.ctrlKey) && !e.defaultPrevented && !e.isComposing && e.keyCode !== 229;
}

function groupBy(items: SearchItem[]) {
  const groups = [...new Set(items.map((item) => item.group))];
  return groups.map((group) => ({
    group,
    items: items.filter((item) => item.group === group),
  }));
}

// compact is the icon in the thin row of AutoAR's frame.
export function SearchDialog({ compact = false }: { compact?: boolean }) {
  const { role } = useCurrentUser();
  const items = getAvailableItems(searchItems).filter((item) => canOpen(item.url, role));
  const [open, setOpen] = React.useState(false);
  const [query, setQuery] = React.useState("");
  const router = useRouter();

  React.useEffect(() => {
    const down = (e: KeyboardEvent) => {
      if (!isSearchShortcut(e) || e.repeat) return;
      const target = e.target;
      if (target instanceof HTMLElement && (target.isContentEditable || target.matches("input, textarea, select"))) {
        return;
      }
      e.preventDefault();
      setOpen(true);
    };
    document.addEventListener("keydown", down);
    return () => document.removeEventListener("keydown", down);
  }, []);

  const handleOpenChange = (value: boolean) => {
    setOpen(value);
    if (!value) setQuery("");
  };

  const handleSelect = (item: SearchItem) => {
    if (item.disabled) return;
    handleOpenChange(false);
    if (item.newTab) {
      window.open(withBasePath(item.url), "_blank", "noopener,noreferrer");
    } else {
      router.push(item.url);
    }
  };

  const renderGroups = (items: SearchItem[]) =>
    groupBy(items).map(({ group, items: groupItems }, index) => (
      <React.Fragment key={group}>
        {index > 0 && <CommandSeparator />}
        <CommandGroup heading={group}>
          {groupItems.map((item) => (
            <CommandItem
              disabled={item.disabled}
              key={`${group}-${item.id}`}
              value={`${item.group} ${item.label}`}
              onSelect={() => handleSelect(item)}
            >
              <span className="flex min-w-0 items-center gap-2">
                {item.icon && <item.icon />}
                <span className="truncate">{item.label}</span>
              </span>
            </CommandItem>
          ))}
        </CommandGroup>
      </React.Fragment>
    ));

  return (
    <>
      {compact ? (
        <Button
          onClick={() => handleOpenChange(true)}
          variant="ghost"
          size="icon-sm"
          className="text-muted-foreground"
          aria-label={t("Search")}
          title={`${t("Search")} (⌘J)`}
        >
          <Search />
        </Button>
      ) : (
        <Button
          onClick={() => handleOpenChange(true)}
          variant="link"
          className="px-0! font-normal text-muted-foreground hover:no-underline"
        >
          <Search data-icon="inline-start" />
          {t("Search")}
          <kbd className="inline-flex h-5 select-none items-center gap-1 rounded border bg-muted px-1.5 font-medium text-[10px]">
            <span className="text-xs">⌘</span>J
          </kbd>
        </Button>
      )}
      <CommandDialog open={open} onOpenChange={handleOpenChange}>
        <Command
          onKeyDown={(e) => {
            // Handle the shortcut before cmdk uses Ctrl+J to move the selection.
            if (!isSearchShortcut(e.nativeEvent)) return;
            e.preventDefault();
            if (!e.repeat) handleOpenChange(false);
          }}
        >
          <CommandInput placeholder={t("Search dashboards, users, and more…")} value={query} onValueChange={setQuery} />
          <CommandList>
            <CommandEmpty>{t("No results found.")}</CommandEmpty>
            {renderGroups(items)}
          </CommandList>
        </Command>
      </CommandDialog>
    </>
  );
}
