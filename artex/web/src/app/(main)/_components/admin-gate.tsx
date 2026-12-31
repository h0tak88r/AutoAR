"use client";

import type { ReactNode } from "react";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { ShieldAlert } from "lucide-react";

import { ReadErrorNotice } from "@/components/read-error-notice";
import { Button } from "@/components/ui/button";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { useCurrentUser } from "@/hooks/use-current-user";
import { t } from "@/i18n";
import { canOpen } from "@/lib/roles";

// AdminGate shows a plain message in place of a page the member cannot use,
// instead of a page full of refused requests.
export function AdminGate({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const { role, error, refetch } = useCurrentUser();

  if (canOpen(pathname, role)) return children;
  if (!role) return error ? <ReadErrorNotice error={error} onRetry={() => void refetch()} /> : null;
  return (
    <Empty>
      <EmptyHeader>
        <EmptyMedia variant="icon">
          <ShieldAlert />
        </EmptyMedia>
        <EmptyTitle>{t("This page is for admins")}</EmptyTitle>
        <EmptyDescription>
          {t("It holds settings for every AutoAi run. Ask an admin if something here needs to change.")}
        </EmptyDescription>
      </EmptyHeader>
      <EmptyContent>
        <Button variant="outline" size="sm" asChild>
          <Link prefetch={false} href="/function/tasks">
            {t("View AutoAi runs")}
          </Link>
        </Button>
      </EmptyContent>
    </Empty>
  );
}
