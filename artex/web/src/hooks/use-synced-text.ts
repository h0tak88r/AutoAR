import * as React from "react";

export function useSyncedText(saved: string, { version = saved, locked = false } = {}) {
  const [state, setState] = React.useState({ text: saved, version, edited: false });
  const changed = state.version !== version;
  const reset = () => setState({ text: saved, version, edited: false });
  if (changed && (state.text === version || (!state.edited && !locked))) reset();
  return {
    text: state.text,
    setText: (text: string) => setState((current) => ({ ...current, text, edited: true })),
    conflict: changed,
    reset,
    overwrote: (base: string) => setState((current) => ({ ...current, version: base })),
  };
}
