import * as React from "react";

export function useLastData<T>(data: T | undefined, scope = ""): T | undefined {
  const [last, setLast] = React.useState({ data, scope });
  if (data !== undefined && (data !== last.data || scope !== last.scope)) setLast({ data, scope });
  return data ?? (last.scope === scope ? last.data : undefined);
}
