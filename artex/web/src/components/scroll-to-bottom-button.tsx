"use client";

import * as React from "react";

import { ArrowDownIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { cn } from "@/lib/utils";

export const DEFAULT_BOTTOM_THRESHOLD = 60;
// A requested scroll should reach the end. Allow for fractional scrollTop against rounded heights.
const SCROLL_END_TOLERANCE = 1;

export interface ScrollMetrics {
  scrollTop: number;
  clientHeight: number;
  scrollHeight: number;
}

export interface StickyScrollTracker {
  atBottom: boolean;
  scrollingToBottom: boolean;
  lastScrollTop: number;
}

export function isViewportAtBottom(el: ScrollMetrics, threshold = DEFAULT_BOTTOM_THRESHOLD): boolean {
  if (el.clientHeight <= 0) return true;
  return el.scrollTop + el.clientHeight >= el.scrollHeight - threshold;
}

export function scrollTopAfterPrepend(
  current: ScrollMetrics,
  previous: Pick<ScrollMetrics, "scrollTop" | "scrollHeight">,
  jumped: boolean,
): number | null {
  const added = current.scrollHeight - previous.scrollHeight;
  if (!jumped) return previous.scrollTop + added;
  // A newer jump supersedes the saved row. Only compensate if the browser left us at the old end.
  const oldEnd = previous.scrollHeight - current.clientHeight;
  return added > 0 && Math.abs(current.scrollTop - oldEnd) <= SCROLL_END_TOLERANCE ? oldEnd + added : null;
}

export function scrollViewportToBottom(
  el: Pick<HTMLElement, "scrollTop" | "scrollHeight"> & Partial<Pick<HTMLElement, "scrollTo">>,
  behavior: ScrollBehavior = "instant",
): void {
  if (typeof el.scrollTo === "function") {
    el.scrollTo({ top: el.scrollHeight, behavior });
    return;
  }
  el.scrollTop = el.scrollHeight;
}

export function stepStickyScrollOnScroll(
  tracker: StickyScrollTracker,
  metrics: ScrollMetrics,
  threshold = DEFAULT_BOTTOM_THRESHOLD,
): { next: StickyScrollTracker; showButton: boolean } {
  const atBottom = isViewportAtBottom(metrics, threshold);
  if (tracker.scrollingToBottom) {
    // Cancel the programmatic smooth scroll if the user actively scrolls back up.
    if (metrics.scrollTop < tracker.lastScrollTop - 2) {
      return {
        next: { atBottom, scrollingToBottom: false, lastScrollTop: metrics.scrollTop },
        showButton: !atBottom,
      };
    }
    if (isViewportAtBottom(metrics, SCROLL_END_TOLERANCE)) {
      return {
        next: { atBottom: true, scrollingToBottom: false, lastScrollTop: metrics.scrollTop },
        showButton: false,
      };
    }
    return {
      next: { atBottom: true, scrollingToBottom: true, lastScrollTop: metrics.scrollTop },
      showButton: false,
    };
  }
  return {
    next: { atBottom, scrollingToBottom: false, lastScrollTop: metrics.scrollTop },
    showButton: !atBottom,
  };
}

export interface UseStickyBottomScrollOptions {
  getViewport: () => HTMLElement | null;
  contentRef?: React.RefObject<HTMLElement | null>;
  atBottomRef?: React.MutableRefObject<boolean>;
  rebindKey?: string | number;
  autoScroll?: boolean;
  suppressAutoScroll?: boolean;
  ignoreScroll?: () => boolean;
  onScroll?: (viewport: HTMLElement, restoreAfterPrepend: () => void) => void;
  threshold?: number;
}

export function useStickyBottomScroll({
  getViewport,
  contentRef,
  atBottomRef: externalAtBottomRef,
  rebindKey,
  autoScroll = true,
  suppressAutoScroll = false,
  ignoreScroll,
  onScroll,
  threshold = DEFAULT_BOTTOM_THRESHOLD,
}: UseStickyBottomScrollOptions) {
  const internalAtBottomRef = React.useRef(autoScroll);
  const atBottomRef = externalAtBottomRef ?? internalAtBottomRef;
  const trackerRef = React.useRef<StickyScrollTracker>({
    atBottom: atBottomRef.current,
    scrollingToBottom: false,
    lastScrollTop: 0,
  });
  const cleanupJumpRef = React.useRef<(() => void) | null>(null);
  const jumpVersion = React.useRef(0);
  const [showScrollToBottom, setShowScrollToBottom] = React.useState(false);

  const clearJump = React.useCallback(() => {
    cleanupJumpRef.current?.();
    cleanupJumpRef.current = null;
  }, []);

  React.useEffect(() => clearJump, [clearJump]);

  const resetToBottom = React.useCallback(() => {
    jumpVersion.current++;
    clearJump();
    const vp = getViewport();
    if (!vp) return;
    scrollViewportToBottom(vp, "instant");
    atBottomRef.current = true;
    trackerRef.current = { atBottom: true, scrollingToBottom: false, lastScrollTop: vp.scrollTop };
    setShowScrollToBottom(false);
  }, [atBottomRef, clearJump, getViewport]);

  const syncBottom = React.useCallback(() => {
    const vp = getViewport();
    if (!vp) return;
    if (autoScroll && !suppressAutoScroll && atBottomRef.current) {
      if (!trackerRef.current.scrollingToBottom) {
        scrollViewportToBottom(vp, "instant");
        trackerRef.current = { atBottom: true, scrollingToBottom: false, lastScrollTop: vp.scrollTop };
        setShowScrollToBottom(false);
      }
      return;
    }
    if (trackerRef.current.scrollingToBottom) return;
    const atBottom = isViewportAtBottom(vp, threshold);
    if (!suppressAutoScroll) {
      atBottomRef.current = atBottom;
      trackerRef.current = { atBottom, scrollingToBottom: false, lastScrollTop: vp.scrollTop };
    }
    setShowScrollToBottom(!atBottom);
  }, [atBottomRef, autoScroll, getViewport, suppressAutoScroll, threshold]);

  const scrollToBottom = React.useCallback(() => {
    if (typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) {
      resetToBottom();
      return;
    }
    const vp = getViewport();
    if (!vp) return;
    jumpVersion.current++;
    clearJump();
    atBottomRef.current = true;
    trackerRef.current = { atBottom: true, scrollingToBottom: true, lastScrollTop: vp.scrollTop };
    setShowScrollToBottom(false);
    // Native anchoring can move the viewport back during a prepend and look like an upward gesture.
    const anchor = vp.style.overflowAnchor;
    vp.style.overflowAnchor = "none";
    scrollViewportToBottom(vp, "smooth");
    const timer = setTimeout(() => {
      clearJump();
      const current = getViewport();
      if (!current) return;
      if (trackerRef.current.scrollingToBottom && !isViewportAtBottom(current, SCROLL_END_TOLERANCE)) {
        scrollViewportToBottom(current, "instant");
      }
      const atBottom = isViewportAtBottom(current, threshold);
      atBottomRef.current = atBottom;
      trackerRef.current = { atBottom, scrollingToBottom: false, lastScrollTop: current.scrollTop };
      setShowScrollToBottom(!atBottom);
    }, 900);
    cleanupJumpRef.current = () => {
      clearTimeout(timer);
      vp.style.overflowAnchor = anchor;
    };
  }, [atBottomRef, clearJump, getViewport, resetToBottom, threshold]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: rebindKey reattaches listeners when the scrollable pane switches sessions/conversations.
  React.useEffect(() => {
    const vp = getViewport();
    if (!vp) return;
    const handleScroll = () => {
      // Track an explicit jump even while passive scroll events are ignored, so scrolling up cancels it.
      if (trackerRef.current.scrollingToBottom || !ignoreScroll?.()) {
        const result = stepStickyScrollOnScroll(
          { ...trackerRef.current, atBottom: atBottomRef.current },
          vp,
          threshold,
        );
        if (!result.next.scrollingToBottom) clearJump();
        trackerRef.current = result.next;
        atBottomRef.current = result.next.atBottom;
        setShowScrollToBottom(result.showButton);
      }
      if (onScroll && !trackerRef.current.scrollingToBottom) {
        const previous = { scrollTop: vp.scrollTop, scrollHeight: vp.scrollHeight };
        const version = jumpVersion.current;
        onScroll(vp, () => {
          if (getViewport() !== vp || trackerRef.current.scrollingToBottom) return;
          const top = scrollTopAfterPrepend(vp, previous, jumpVersion.current !== version);
          if (top !== null) vp.scrollTop = top;
        });
      }
    };
    vp.addEventListener("scroll", handleScroll, { passive: true });
    return () => vp.removeEventListener("scroll", handleScroll);
  }, [atBottomRef, clearJump, getViewport, ignoreScroll, onScroll, rebindKey, threshold]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: rebindKey reattaches ResizeObserver when switching sessions/conversations.
  React.useEffect(() => {
    const vp = getViewport();
    const content = contentRef?.current ?? null;
    if ((!vp && !content) || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => {
      syncBottom();
    });
    if (content) ro.observe(content);
    if (vp && vp !== content) ro.observe(vp);
    return () => ro.disconnect();
  }, [contentRef, getViewport, rebindKey, syncBottom]);

  return {
    atBottomRef,
    showScrollToBottom,
    scrollToBottom,
    resetToBottom,
    syncBottom,
  };
}

export function ScrollToBottomButton({
  visible,
  onClick,
  className,
}: {
  visible: boolean;
  onClick: () => void;
  className?: string;
}) {
  if (!visible) return null;
  return (
    <Button
      type="button"
      variant="outline"
      size="icon"
      onClick={onClick}
      aria-label={t("Scroll to end")}
      title={t("Scroll to end")}
      className={cn(
        "absolute bottom-3 left-1/2 z-20 -translate-x-1/2 rounded-full bg-background/95 shadow-md backdrop-blur-sm hover:bg-muted",
        className,
      )}
    >
      <ArrowDownIcon className="size-4" />
    </Button>
  );
}

export function ScrollToEndArea({
  children,
  className,
  viewportClassName,
  buttonClassName,
  autoScroll = false,
  contentKey,
  threshold = DEFAULT_BOTTOM_THRESHOLD,
}: {
  children: React.ReactNode;
  className?: string;
  viewportClassName?: string;
  buttonClassName?: string;
  autoScroll?: boolean;
  contentKey?: unknown;
  threshold?: number;
}) {
  const viewportRef = React.useRef<HTMLDivElement>(null);
  const contentRef = React.useRef<HTMLDivElement>(null);
  const getViewport = React.useCallback(() => viewportRef.current, []);
  const { showScrollToBottom, scrollToBottom, syncBottom } = useStickyBottomScroll({
    getViewport,
    contentRef,
    autoScroll,
    threshold,
  });

  // biome-ignore lint/correctness/useExhaustiveDependencies: contentKey re-evaluates overflow or sticky anchoring when content changes.
  React.useLayoutEffect(() => {
    syncBottom();
  }, [contentKey, syncBottom]);

  return (
    <div className={cn("relative flex min-h-0 min-w-0 flex-col", className)}>
      <div ref={viewportRef} className={cn("min-h-0 flex-1 overflow-auto", viewportClassName)}>
        <div ref={contentRef} className="min-w-0">
          {children}
        </div>
      </div>
      <ScrollToBottomButton visible={showScrollToBottom} onClick={scrollToBottom} className={buttonClassName} />
    </div>
  );
}
