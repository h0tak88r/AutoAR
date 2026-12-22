import * as React from "react";

import type { QueryObserverResult } from "@tanstack/react-query";
import { toast } from "sonner";

export function useQueryErrorToast(
  query: Pick<QueryObserverResult, "error" | "errorUpdatedAt">,
  format: (message: string) => string,
) {
  const { error, errorUpdatedAt } = query;
  const formatRef = React.useRef(format);
  formatRef.current = format;
  React.useEffect(() => {
    if (error && errorUpdatedAt) toast.error(formatRef.current(error.message));
  }, [error, errorUpdatedAt]);
}
