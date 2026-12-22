import * as React from "react";

import { hashKey, type QueryKey, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";

import { t } from "@/i18n";

import { type ReadState, watchFreshRead } from "./fresh-read";

const NOT_READ: ReadState = { fresh: false, seen: false };

export function retryToast(id: string, message: string, retry: () => Promise<void>) {
  toast.error(t("Load failed: {error}", { error: message }), {
    id,
    duration: Number.POSITIVE_INFINITY,
    action: {
      label: t("Retry"),
      onClick: (event) => {
        event.preventDefault();
        void retry();
      },
    },
  });
}

type ReadOptions = { enabled?: boolean; quietAfterSeen?: boolean; silent?: boolean };

export function useReadState(
  queryKey: QueryKey,
  { enabled = true, quietAfterSeen = false, silent = false }: ReadOptions = {},
): ReadState {
  const queryClient = useQueryClient();
  const keyHash = hashKey(queryKey);
  const keyRef = React.useRef(queryKey);
  keyRef.current = queryKey;
  const [state, setState] = React.useState<{ key: string; read: ReadState } | null>(null);
  React.useEffect(() => {
    setState(null);
    if (!enabled) return;
    let seen = false;
    const watch = watchFreshRead(queryClient, keyRef.current, {
      onChange: (_key, read) => {
        seen = read.seen;
        setState({ key: keyHash, read });
        if (read.fresh) toast.dismiss(keyHash);
      },
      onFailed: (_key, error, retry) => {
        if (silent || (quietAfterSeen && seen)) return;
        retryToast(keyHash, error.message, retry);
      },
    });
    return () => {
      watch.stop();
      toast.dismiss(keyHash);
    };
  }, [queryClient, keyHash, enabled, quietAfterSeen, silent]);
  return enabled && state?.key === keyHash ? state.read : NOT_READ;
}

export function useFreshRead(queryKey: QueryKey, options?: ReadOptions): boolean {
  return useReadState(queryKey, options).fresh;
}
