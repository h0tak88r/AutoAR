"use client";

import * as React from "react";

import { FileUpIcon, Loader2Icon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { HuntAccountFile, HuntAccountsRead, HuntProgramRef } from "@/lib/types";

import { usualSite } from "../_state/account-file";
import type { ProgramTaskAction, ProgramTaskState } from "../_state/program-task.reducer";

type Read = { program: HuntProgramRef; file: HuntAccountFile; found: HuntAccountsRead; site: string };

// useAccountFile imports test accounts of the program from a .txt or .csv file: the button that
// chooses it, and what AutoAR read in it, before it is saved and the accounts are ticked.
export function useAccountFile(state: ProgramTaskState, dispatch: React.Dispatch<ProgramTaskAction>) {
  const { program } = state;
  const input = React.useRef<HTMLInputElement>(null);
  const [read, setRead] = React.useState<Read | null>(null);
  const [busy, setBusy] = React.useState(false);

  async function run(work: () => Promise<void>) {
    setBusy(true);
    try {
      await work();
    } catch (e) {
      toast.error(t("Could not import the accounts: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  }
  const choose = (chosen: File | undefined) =>
    run(async () => {
      setRead(null);
      if (!chosen || !program) return;
      if (chosen.size > 1 << 20) throw new Error(t("The file is larger than 1 MB."));
      const file = { name: chosen.name, text: await chosen.text() };
      const found = await api.importHuntAccounts(program, file, { check: true });
      setRead({ program, file, found, site: usualSite(state.targets) });
    });
  const save = (from: Read) =>
    run(async () => {
      const { ids } = await api.importHuntAccounts(from.program, from.file, { site: from.site.trim() });
      setRead(null);
      const accounts = await api.huntTestAccounts(from.program.platform, from.program.handle);
      dispatch({ type: "accountsImported", program: from.program, accounts, ids });
      toast.success(t("Accounts imported and ticked: {count}", { count: ids.length }));
    });

  return {
    button: (
      <>
        <input
          ref={input}
          type="file"
          className="hidden"
          aria-label={t("Import")}
          accept=".txt,.csv,.tsv,text/plain,text/csv"
          onChange={(e) => {
            void choose(e.target.files?.[0]);
            e.target.value = ""; // the same file can be chosen again
          }}
        />
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={!program || busy}
          title={
            program ? t("A .csv or .txt file with site, login and password per line") : t("Choose a program first.")
          }
          onClick={() => input.current?.click()}
        >
          {busy ? <Loader2Icon className="size-4 animate-spin" /> : <FileUpIcon className="size-4" />} {t("Import")}
        </Button>
      </>
    ),
    panel: read && read.program === program && (
      <AccountsRead
        read={read}
        busy={busy}
        onSite={(site) => setRead({ ...read, site })}
        onImport={() => void save(read)}
        onCancel={() => setRead(null)}
      />
    ),
  };
}

export function AccountsRead({
  read,
  busy,
  onSite,
  onImport,
  onCancel,
}: {
  read: Read;
  busy: boolean;
  onSite: (site: string) => void;
  onImport: () => void;
  onCancel: () => void;
}) {
  const { rows, skipped, left_out: leftOut, needs_site: needsSite } = read.found;
  return (
    <div className="grid gap-3 rounded-lg border p-3 text-xs">
      <div className="font-medium text-sm [overflow-wrap:anywhere]">
        {rows.length > 0
          ? t("Accounts in {file}: {count}", { file: read.file.name, count: rows.length })
          : t("No account found in {file}.", { file: read.file.name })}
      </div>
      {rows.length > 0 && (
        <ul className="grid max-h-40 gap-1.5 overflow-y-auto">
          {rows.map((row) => (
            <li key={row.line} className="[overflow-wrap:anywhere]">
              {row.login}
              <span className="block text-muted-foreground">
                {[row.host, row.role, row.note, row.known && t("saved already, gets this password")]
                  .filter(Boolean)
                  .join(" · ")}
              </span>
            </li>
          ))}
        </ul>
      )}
      {skipped.length > 0 && (
        <ul className="max-h-24 overflow-y-auto text-muted-foreground">
          {skipped.map(({ line, why }) => (
            <li key={line}>{t("Line {line} is left out: {why}", { line, why })}</li>
          ))}
        </ul>
      )}
      {leftOut.length > 0 && (
        <p className="text-muted-foreground">
          {t("Not imported from the columns: {columns}", { columns: leftOut.join(", ") })}
        </p>
      )}
      {needsSite > 0 && (
        <div className="grid gap-2">
          <Label htmlFor="account-file-site">{t("Site of the accounts that have none")}</Label>
          <Input
            id="account-file-site"
            placeholder="app.example.com"
            value={read.site}
            onChange={(e) => onSite(e.target.value)}
          />
        </div>
      )}
      <div className="flex gap-2">
        {rows.length > 0 && (
          <Button type="button" size="sm" disabled={busy || (needsSite > 0 && !read.site.trim())} onClick={onImport}>
            {t("Import")}
          </Button>
        )}
        <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={onCancel}>
          {t("Cancel")}
        </Button>
      </div>
    </div>
  );
}
