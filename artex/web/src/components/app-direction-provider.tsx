"use client";

import type { ReactNode } from "react";
import { useEffect, useState } from "react";

import { DirectionProvider } from "@/components/ui/direction";
import { type Direction, direction as detectedDirection } from "@/i18n";

// AppDirectionProvider gives Radix primitives (ScrollArea, Tabs, ...) the active
// writing direction. Radix reads direction from DirectionProvider or a dir prop,
// not from <html dir>. The static prerender has no browser locale, so start at
// ltr and apply the client-detected direction after mount; changing locale
// reloads the page, so no subscription is needed.
export function AppDirectionProvider({ children }: { children: ReactNode }) {
  const [direction, setDirection] = useState<Direction>("ltr");

  useEffect(() => {
    setDirection(detectedDirection);
  }, []);

  return <DirectionProvider dir={direction}>{children}</DirectionProvider>;
}
