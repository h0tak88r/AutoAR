"use client";

import * as React from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { HuntProgramRef } from "@/lib/types";

const OWN_PAGE = "Self-hosted";
const PLATFORMS = [OWN_PAGE, "HackerOne", "Bugcrowd", "Intigriti", "YesWeHack"];

// OwnProgramForm writes down a program that no platform gives AutoAR: a private invitation
// or a company's own. AutoAR stores it like any other and the hunt starts from it. It is
// edited in AutoAR, on Assets, Programs.
export function OwnProgramForm({
  name: typed,
  onAdded,
  onCancel,
}: {
  name: string;
  onAdded: (program: HuntProgramRef) => void;
  onCancel: () => void;
}) {
  const [draft, setDraft] = React.useState({
    name: typed,
    platform: OWN_PAGE,
    url: "",
    in_scope: "",
    out_of_scope: "",
    rules: "",
  });
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState("");
  const id = React.useId();
  const set = (patch: Partial<typeof draft>) => setDraft((current) => ({ ...current, ...patch }));
  const complete = draft.name.trim() !== "" && draft.in_scope.trim() !== "";

  const add = async () => {
    setSaving(true);
    setError("");
    try {
      onAdded(await api.addOwnProgram(draft));
    } catch (failure) {
      setError((failure as Error).message);
      setSaving(false);
    }
  };

  return (
    <div className="grid gap-4 rounded-lg border p-4 *:min-w-0">
      <div className="grid gap-4 sm:grid-cols-2 *:min-w-0">
        <div className="grid gap-2">
          <Label htmlFor={`${id}-name`}>{t("Name")}</Label>
          <Input
            id={`${id}-name`}
            autoFocus
            maxLength={200}
            value={draft.name}
            onChange={(event) => set({ name: event.target.value })}
          />
        </div>
        <div className="grid gap-2">
          <Label htmlFor={`${id}-platform`}>{t("Runs on")}</Label>
          <Select value={draft.platform} onValueChange={(platform) => set({ platform })}>
            <SelectTrigger id={`${id}-platform`} className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {PLATFORMS.map((platform) => (
                <SelectItem key={platform} value={platform}>
                  {platform === OWN_PAGE ? t("The company's own page") : platform}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </div>
      <div className="grid gap-2">
        <Label htmlFor={`${id}-url`}>{t("Link")}</Label>
        <Input
          id={`${id}-url`}
          inputMode="url"
          placeholder="https://"
          value={draft.url}
          onChange={(event) => set({ url: event.target.value })}
        />
      </div>
      <div className="grid gap-4 sm:grid-cols-2 *:min-w-0">
        <div className="grid content-start gap-2">
          <Label htmlFor={`${id}-in`}>{t("In scope")}</Label>
          <Textarea
            id={`${id}-in`}
            rows={5}
            spellCheck={false}
            className="font-mono text-xs"
            value={draft.in_scope}
            onChange={(event) => set({ in_scope: event.target.value })}
          />
          <p className="text-muted-foreground text-xs">{t("One per line, *.example.com for all subdomains.")}</p>
        </div>
        <div className="grid content-start gap-2">
          <Label htmlFor={`${id}-out`}>{t("Out of scope")}</Label>
          <Textarea
            id={`${id}-out`}
            rows={5}
            spellCheck={false}
            className="font-mono text-xs"
            value={draft.out_of_scope}
            onChange={(event) => set({ out_of_scope: event.target.value })}
          />
        </div>
      </div>
      <div className="grid gap-2">
        <Label htmlFor={`${id}-rules`}>{t("Rules")}</Label>
        <Textarea
          id={`${id}-rules`}
          rows={4}
          placeholder={t("What the program allows and forbids. The AutoAi run follows it.")}
          value={draft.rules}
          onChange={(event) => set({ rules: event.target.value })}
        />
      </div>
      {error && (
        <p role="alert" className="text-destructive text-sm">
          {error}
        </p>
      )}
      <div className="flex justify-end gap-2">
        <Button type="button" variant="ghost" size="sm" onClick={onCancel}>
          {t("Cancel")}
        </Button>
        <Button type="button" size="sm" disabled={!complete || saving} onClick={add}>
          {saving && <Spinner />}
          {t("Add program")}
        </Button>
      </div>
    </div>
  );
}
