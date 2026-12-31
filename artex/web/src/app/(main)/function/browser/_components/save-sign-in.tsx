"use client";

import * as React from "react";

import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { t } from "@/i18n";
import type { SignInOffer, SignInToSave } from "@/lib/types";

const ANOTHER = "another";

type Props = {
  offer: SignInOffer;
  onSave: (signIn: SignInToSave) => Promise<unknown>;
  onHandBack: () => void;
  onClose: () => void; // the person keeps the browser
};

// SaveSignIn asks a person who hands a browser back whether later hunts may start with the
// sign-in they made there. Nothing is saved without the click.
export function SaveSignIn({ offer, onSave, onHandBack, onClose }: Props) {
  const accounts = offer.accounts ?? [];
  const shown = accounts.findIndex((a) => a.shown);
  const [chosen, setChosen] = React.useState(() => {
    if (shown >= 0) return String(shown);
    return accounts.length > 0 ? "" : ANOTHER;
  });
  const [login, setLogin] = React.useState("");
  const [shows, setShows] = React.useState(shown >= 0 ? accounts[shown].login : "");
  const [also, setAlso] = React.useState<string[]>([]);
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState("");
  const id = React.useId();

  const account = chosen === ANOTHER ? { login: login.trim(), host: "" } : accounts[Number(chosen || "-1")];
  const ready = Boolean(account?.login) && shows.trim().length >= 4;

  async function save(e: React.FormEvent) {
    e.preventDefault();
    if (!account || !ready) return;
    setSaving(true);
    setError("");
    try {
      await onSave({ login: account.login, host: account.host, shows: shows.trim(), also });
      toast.success(t("The sign-in of {name} is saved", { name: account.login }));
      onHandBack();
    } catch (e) {
      setError((e as Error).message);
      setSaving(false);
    }
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !saving && onClose()}>
      <DialogContent className="sm:max-w-md">
        <form className="grid gap-4" onSubmit={(e) => void save(e)}>
          <DialogHeader>
            <DialogTitle>{t("Save this sign-in?")}</DialogTitle>
            <DialogDescription>
              {t(
                "The other agents and later AutoAi runs then start signed in on {site}. It is kept encrypted, and its cookies are sent to the AI models.",
                { site: offer.site ?? "" },
              )}
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-1.5">
            <Label htmlFor={`${id}-account`}>{t("Account")}</Label>
            {accounts.length > 0 && (
              <Select value={chosen} onValueChange={setChosen}>
                <SelectTrigger id={`${id}-account`} className="w-full">
                  <SelectValue placeholder={t("Who is signed in?")} />
                </SelectTrigger>
                <SelectContent>
                  {accounts.map((a, i) => (
                    <SelectItem key={`${a.login} ${a.host}`} value={String(i)}>
                      <span className="truncate">{a.login}</span>
                      <span className="truncate text-muted-foreground text-xs">{a.host}</span>
                    </SelectItem>
                  ))}
                  <SelectItem value={ANOTHER}>{t("Another account")}</SelectItem>
                </SelectContent>
              </Select>
            )}
            {chosen === ANOTHER && (
              <Input
                id={accounts.length > 0 ? undefined : `${id}-account`}
                aria-label={t("User name or e-mail address")}
                placeholder={t("User name or e-mail address")}
                autoComplete="off"
                value={login}
                onChange={(e) => setLogin(e.target.value)}
              />
            )}
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor={`${id}-shows`}>{t("Text on the page that shows who is signed in")}</Label>
            <Input
              id={`${id}-shows`}
              autoComplete="off"
              value={shows}
              aria-describedby={`${id}-why`}
              onChange={(e) => setShows(e.target.value)}
            />
            <p id={`${id}-why`} className="text-muted-foreground text-xs">
              {t("Such as the name or e-mail address. When it is not there any more, the sign-in counts as expired.")}
            </p>
          </div>
          {offer.opened?.map((host) => (
            // biome-ignore lint/a11y/noLabelWithoutControl: Checkbox renders the control inside this label.
            <label key={host} className="flex cursor-pointer items-center gap-2 text-sm">
              <Checkbox
                checked={also.includes(host)}
                onCheckedChange={(on) =>
                  setAlso((now) => (on === true ? [...now, host] : now.filter((h) => h !== host)))
                }
              />
              {t("Also keep the sign-in on {host}, which is not in the program's scope", { host })}
            </label>
          ))}
          {error && (
            <p className="text-destructive text-sm" role="alert">
              {error}
            </p>
          )}
          <DialogFooter>
            <Button type="button" variant="outline" disabled={saving} onClick={onHandBack}>
              {t("Only hand back")}
            </Button>
            <Button type="submit" disabled={!ready || saving}>
              {saving && <Spinner className="size-3.5" />}
              {t("Save and hand back")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
