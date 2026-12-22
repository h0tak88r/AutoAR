"use client";

import { ChevronDownIcon, PlusIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { t } from "@/i18n";
import type { HuntTestAccount } from "@/lib/types";

import { AccountName } from "../../_components/program-task-fields";

type Props = { accounts: HuntTestAccount[]; error: string; disabled: boolean; onAdd: (id: number) => void };

// SavedAccounts offers the test accounts that AutoAR has for the hunt's program and the
// hunt does not have yet, so that nobody types them. Their passwords do not come here.
export function SavedAccounts({ accounts, error, disabled, onAdd }: Props) {
  if (error) {
    return (
      <p className="text-destructive text-xs" role="alert">
        {t("Could not load the test accounts: {error}", { error })}
      </p>
    );
  }
  if (accounts.length === 0) return null;
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button size="sm" variant="outline" className="w-fit" disabled={disabled}>
          <PlusIcon /> {t("Add a saved account")} <ChevronDownIcon />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent className="w-80 max-w-[calc(100vw-2rem)]">
        <DropdownMenuLabel className="font-normal">
          {t("The agents sign in with it, so its password is sent to the AI models.")}
        </DropdownMenuLabel>
        {accounts.map((account) => (
          <DropdownMenuItem key={account.id} onSelect={() => onAdd(account.id)}>
            <AccountName account={account} />
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
