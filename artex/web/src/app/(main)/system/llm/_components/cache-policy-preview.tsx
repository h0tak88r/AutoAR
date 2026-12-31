"use client";

import * as React from "react";

import { useQuery } from "@tanstack/react-query";

import { t } from "@/i18n";
import { api } from "@/lib/api";
import { queryKeys } from "@/lib/query/keys";
import type { LLMPolicyInput } from "@/lib/types";

const PLATFORMS: Record<string, string> = {
  tokenhub: "Tencent TokenHub",
  openrouter: "OpenRouter",
  fireworks: "Fireworks AI",
  "huawei-maas": "Huawei MaaS",
  opencode: "OpenCode",
  ark: "Volcengine Ark",
  openai: "OpenAI",
};

export function CachePolicyPreview({ input, enabled }: { input: LLMPolicyInput; enabled: boolean }) {
  // Key responses to all relevant draft fields so an earlier request can never
  // describe newer settings, including while the next request is debouncing.
  const requestKey = JSON.stringify(input);
  const [sentKey, setSentKey] = React.useState("");
  React.useEffect(() => {
    if (!enabled) return;
    const timer = setTimeout(() => setSentKey(requestKey), 250);
    return () => clearTimeout(timer);
  }, [enabled, requestKey]);
  const preview = useQuery({
    queryKey: queryKeys.previewLLMPolicy(sentKey),
    queryFn: () => api.previewLLMPolicy(JSON.parse(sentKey)),
    enabled: enabled && sentKey === requestKey,
  });

  const current =
    sentKey === requestKey
      ? { policy: preview.data, error: preview.error ? preview.error.message : undefined }
      : undefined;
  const policy = current?.policy;
  const notSent = t("Not sent (disabled).");
  return (
    <section
      className="rounded-lg border bg-muted/30 p-3 text-sm"
      aria-label={t("Provider & cache behavior")}
      aria-live="polite"
    >
      <h3 className="font-semibold text-sm">{t("Provider & cache behavior")}</h3>
      <p className="mt-1 text-muted-foreground text-xs">
        {t("Preview of these settings; changes take effect after saving.")}
      </p>
      {current?.error ? (
        <p className="mt-2 text-destructive">{t("Cannot preview these settings: {error}", { error: current.error })}</p>
      ) : !policy ? (
        <p className="mt-2 text-muted-foreground">{t("Resolving provider policy…")}</p>
      ) : (
        <>
          <dl className="mt-3 grid gap-2">
            <div>
              <dt className="text-muted-foreground">{t("Endpoint platform")}</dt>
              <dd className="font-medium">
                {policy.platform === "unknown"
                  ? t("Unrecognized endpoint or API format")
                  : (PLATFORMS[policy.platform] ?? policy.platform)}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">{t("Session routing header")}</dt>
              <dd>
                {policy.session_header
                  ? t("{header} · stable within each session ({source}).", {
                      header: policy.session_header,
                      source: policy.header_source === "custom" ? t("Custom") : t("Automatic"),
                    })
                  : policy.header_source === "off"
                    ? notSent
                    : t("Not sent (no verified automatic support for this endpoint and format).")}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">prompt_cache_key</dt>
              <dd>
                {policy.prompt_cache_key
                  ? t("Sent · stable key per session ({source}).", {
                      source: policy.cache_key_source === "session" ? t("Use session key") : t("Automatic"),
                    })
                  : policy.cache_key_source === "off"
                    ? notSent
                    : t("Not sent (no verified automatic support for this endpoint and format).")}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">{t("Expired session recovery")}</dt>
              <dd>
                {policy.recover_session
                  ? t(
                      "TokenHub HTTP 410 / 410001: rotate the routing ID and retry once; the conversation stays unchanged.",
                    )
                  : input.session_recovery_mode === "off"
                    ? t("Off")
                    : policy.platform === "tokenhub"
                      ? t("Inactive: requires the TokenHub X-Session-ID header.")
                      : t("No automatic recovery for this endpoint.")}
              </dd>
            </div>
          </dl>
          <p className="mt-3 text-muted-foreground text-xs">
            {t(
              "These hints can improve cache reuse. Actual hits depend on the provider and matching prompt prefixes; disabling hints does not disable the provider's cache.",
            )}
          </p>
        </>
      )}
    </section>
  );
}
