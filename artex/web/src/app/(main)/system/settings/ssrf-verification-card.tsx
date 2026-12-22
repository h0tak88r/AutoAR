"use client";

import * as React from "react";

import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { t } from "@/i18n";
import { api } from "@/lib/api";

export function SSRFVerificationCard() {
  const [url, setURL] = React.useState("");
  const [saved, setSaved] = React.useState<string | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  const load = React.useCallback(async () => {
    setBusy(true);
    setError("");
    try {
      const config = await api.ssrfVerification();
      setURL(config.url);
      setSaved(config.url);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }, []);
  React.useEffect(() => {
    void load();
  }, [load]);
  const save = async () => {
    setBusy(true);
    setError("");
    try {
      const config = await api.setSSRFVerification(url);
      setURL(config.url);
      setSaved(config.url);
      toast.success(t("Saved"));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card data-testid="ssrf-verification-settings">
      <CardHeader>
        <CardTitle>{t("SSRF verification")}</CardTitle>
        <CardDescription>
          {t(
            "Use the exact HTTP(S) verification URL required by your SRC program. This global setting applies to new agent runs, including tasks for other programs. Clear it to restore default behavior.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <Label htmlFor="ssrf-verification-url">{t("Verification URL")}</Label>
        <Input
          id="ssrf-verification-url"
          type="url"
          value={url}
          maxLength={2048}
          placeholder="https://verify.example/ssrf"
          disabled={busy || saved === null}
          autoComplete="off"
          spellCheck={false}
          onChange={(e) => setURL(e.target.value)}
        />
        <p className="text-xs text-muted-foreground">
          {t(
            "The complete URL is shared with agents; do not include credentials. Saving does not contact the URL or verify SSRF. This guides agents, not network access controls.",
          )}
        </p>
        <p className="text-xs text-muted-foreground">
          {t(
            "LLM recording may retain this URL in request history. Clearing this setting does not delete past recordings.",
          )}
        </p>
        {error && (
          <p role="alert" className="break-words text-sm text-destructive">
            {error}
          </p>
        )}
        <div className="flex gap-2">
          <Button size="sm" onClick={save} disabled={busy || saved === null || url === saved}>
            {t("Save")}
          </Button>
          {saved === null ? (
            <Button size="sm" variant="outline" onClick={load} disabled={busy}>
              {t("Reload")}
            </Button>
          ) : (
            <Button size="sm" variant="outline" onClick={() => setURL("")} disabled={busy || !url}>
              {t("Clear")}
            </Button>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
