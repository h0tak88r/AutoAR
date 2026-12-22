"use client";

import * as React from "react";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { ChevronDown } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { useCurrentUser } from "@/hooks/use-current-user";
import { t } from "@/i18n";
import { inAutoarMenu, routePath } from "@/lib/autoar";
import { canOpen } from "@/lib/roles";
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";

// MoreMenu lists the pages that AutoAR's own menu leaves out, by role.
export function MoreMenu() {
  const { role } = useCurrentUser();
  const here = routePath(usePathname(), "");
  const groups = sidebarItems
    .map((group) => ({
      id: group.id,
      items: group.items.flatMap((item) =>
        item.subItems || inAutoarMenu(item.url) || !canOpen(item.url, role) ? [] : [item],
      ),
    }))
    .filter((group) => group.items.length > 0);

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="sm" className="h-7 text-xs">
          {t("More")}
          <ChevronDown data-icon="inline-end" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-52">
        {groups.map((group, index) => (
          <React.Fragment key={group.id}>
            {index > 0 && <DropdownMenuSeparator />}
            {group.items.map((item) => {
              const current = routePath(item.url, "") === here;
              return (
                <DropdownMenuItem key={item.id} asChild className={current ? "font-medium text-primary" : undefined}>
                  <Link prefetch={false} href={item.url} aria-current={current ? "page" : undefined}>
                    {item.icon && <item.icon />}
                    {item.title}
                  </Link>
                </DropdownMenuItem>
              );
            })}
          </React.Fragment>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
