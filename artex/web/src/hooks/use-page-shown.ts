"use client";

import * as React from "react";

import { frameHidden } from "@/lib/polling";

// usePageShown tells whether this page can be seen: its browser tab is in front, and
// AutoAR, which keeps this app loaded in a frame, shows it.
export function usePageShown(): boolean {
  const [shown, setShown] = React.useState(true);
  React.useEffect(() => {
    const look = () => setShown(document.visibilityState !== "hidden" && !frameHidden());
    const timer = setInterval(look, 1000); // a frame is not told that it is hidden
    document.addEventListener("visibilitychange", look);
    return () => {
      clearInterval(timer);
      document.removeEventListener("visibilitychange", look);
    };
  }, []);
  return shown;
}
