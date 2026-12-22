"use client";

import * as React from "react";

import { CircleDotIcon, DownloadIcon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Field, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { BASE_PATH } from "@/lib/base-path";

// RecordBrowserDialog hands out the extension that records a tab of the reader's own
// Chrome into this page.
export function RecordBrowserDialog() {
  return (
    <Dialog>
      <DialogTrigger asChild>
        <Button variant="ghost" size="sm" className="h-8">
          <CircleDotIcon className="size-3.5" />
          {t("Record your browser")}
        </Button>
      </DialogTrigger>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{t("Record your browser")}</DialogTitle>
          <DialogDescription>
            {t(
              "An extension for Chrome copies the requests and answers of one tab to this page, passwords you send included.",
            )}
          </DialogDescription>
        </DialogHeader>
        <Steps />
      </DialogContent>
    </Dialog>
  );
}

// Steps lives as long as the dialog is open, and the token with it.
function Steps() {
  const [token, setToken] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  const run = async (work: () => Promise<void>) => {
    setBusy(true);
    try {
      await work();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <ol className="list-decimal space-y-4 ps-5 text-sm">
      <li className="space-y-2">
        <p>{t("Download the extension and unzip it.")}</p>
        <Button variant="outline" size="sm" disabled={busy} onClick={() => run(api.downloadTrafficExtension)}>
          <DownloadIcon />
          {t("Download")}
        </Button>
      </li>
      <li>{t("Open chrome://extensions, turn on Developer mode, press Load unpacked and choose the folder.")}</li>
      <li className="space-y-2">
        <p>{t("Open the extension, paste these two values and save.")}</p>
        <Value id="extension-address" label="ARTEX URL" value={window.location.origin + BASE_PATH} />
        {token ? (
          <Value id="extension-token" label={t("Token")} value={token} secret />
        ) : (
          <Button
            variant="outline"
            size="sm"
            disabled={busy}
            onClick={() => run(async () => setToken((await api.signInToken()).token))}
          >
            {t("Make a token")}
          </Button>
        )}
        <p className="text-muted-foreground text-xs">
          {t("The token signs in as you for 30 days. It ends when you sign out or change your password.")}
        </p>
      </li>
      <li>{t("Go to the tab to record and press Start capture. Stop sends the rest.")}</li>
    </ol>
  );
}

function Value({ id, label, value, secret }: { id: string; label: string; value: string; secret?: boolean }) {
  return (
    <Field>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <div className="flex gap-2">
        <Input id={id} readOnly type={secret ? "password" : "text"} value={value} className="font-mono text-xs" />
        <CopyButton text={value} />
      </div>
    </Field>
  );
}
