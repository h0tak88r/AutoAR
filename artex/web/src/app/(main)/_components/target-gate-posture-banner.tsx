"use client";

import { useEffect, useState } from "react";

import Link from "next/link";

import { t } from "@/i18n";
import { api, TARGET_GATE_POSTURE_REFRESH_EVENT } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import { createPostureRefresher, readPostureCounts, type TargetGatePostureCounts } from "@/lib/target-gate-posture";

type Posture = { kind: "loading" } | { kind: "unavailable" } | ({ kind: "ready" } & TargetGatePostureCounts);

// A gate change is a security decision. Read the committed DB state instead of
// reusing the startup warning, and keep a failed read visibly unknown.
export function TargetGatePostureBanner() {
  const [posture, setPosture] = useState<Posture>({ kind: "loading" });

  useEffect(() => {
    const refresher = createPostureRefresher(
      (signal) => api.targetGatePosture(signal),
      (result) => {
        const counts = readPostureCounts(result);
        setPosture(counts === null ? { kind: "unavailable" } : { kind: "ready", ...counts });
      },
      () => setPosture({ kind: "unavailable" }),
    );

    void refresher.refresh();
    const stop = setVisibleInterval(refresher.refresh, 15_000);
    window.addEventListener("focus", refresher.refresh);
    window.addEventListener(TARGET_GATE_POSTURE_REFRESH_EVENT, refresher.refresh);
    return () => {
      refresher.dispose();
      stop();
      window.removeEventListener("focus", refresher.refresh);
      window.removeEventListener(TARGET_GATE_POSTURE_REFRESH_EVENT, refresher.refresh);
    };
  }, []);

  if (posture.kind === "loading" || (posture.kind === "ready" && posture.ungated === 0 && posture.turbo === 0)) {
    return null;
  }

  return (
    <div
      role="alert"
      className="flex shrink-0 flex-wrap items-center justify-center gap-x-2 border-amber-500/40 border-b bg-amber-500/10 px-4 py-1 text-amber-900 text-xs dark:text-amber-200"
    >
      {posture.kind === "unavailable" ? (
        <span>{t("Target-gate status is unavailable. Check task settings before proceeding.")}</span>
      ) : (
        <>
          {posture.ungated > 0 && (
            <span>
              {t(
                "Target approvals are off for {count} unfinished tasks ({optOut} explicit opt-outs). Other network controls apply separately.",
                {
                  count: posture.ungated,
                  optOut: posture.optedOut,
                },
              )}
            </span>
          )}
          {posture.turbo > 0 && (
            <span>
              {t(
                "Turbo mode accepts approvals automatically for {count} unfinished tasks. Block rules and other network controls still apply.",
                { count: posture.turbo },
              )}
            </span>
          )}
        </>
      )}
      <Link prefetch={false} href="/function/tasks" className="font-medium underline underline-offset-2">
        {t("View tasks")}
      </Link>
    </div>
  );
}
