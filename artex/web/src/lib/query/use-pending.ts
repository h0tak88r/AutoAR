import { type MutationKey, useMutationState } from "@tanstack/react-query";

/** Variables of the mutations still waiting under this key, oldest first. Show them over the confirmed cache data. */
export function usePendingVariables<T>(mutationKey: MutationKey): T[] {
  return useMutationState({
    filters: { mutationKey, exact: true, status: "pending" },
    select: (mutation) => mutation.state.variables as T,
  });
}
