import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import test from "node:test";

const {
  DEFAULT_BOTTOM_THRESHOLD,
  ScrollToBottomButton,
  ScrollToEndArea,
  isViewportAtBottom,
  scrollTopAfterPrepend,
  scrollViewportToBottom,
  stepStickyScrollOnScroll,
  useStickyBottomScroll,
} = await import("@/components/scroll-to-bottom-button");

test("isViewportAtBottom returns true when within threshold or without overflow", () => {
  assert.equal(isViewportAtBottom({ scrollTop: 0, clientHeight: 0, scrollHeight: 500 }), true);
  assert.equal(isViewportAtBottom({ scrollTop: 0, clientHeight: 400, scrollHeight: 400 }), true);
  assert.equal(
    isViewportAtBottom({ scrollTop: 400, clientHeight: 400, scrollHeight: 800 + DEFAULT_BOTTOM_THRESHOLD }),
    true,
  );
  assert.equal(
    isViewportAtBottom({ scrollTop: 400, clientHeight: 400, scrollHeight: 800 + DEFAULT_BOTTOM_THRESHOLD + 1 }),
    false,
  );
});

test("stepStickyScrollOnScroll keeps button hidden during downward smooth scroll and cancels on upward scroll", () => {
  const start = { atBottom: true, scrollingToBottom: true, lastScrollTop: 100 };

  const mid = stepStickyScrollOnScroll(start, { scrollTop: 350, clientHeight: 400, scrollHeight: 1200 });
  assert.equal(mid.showButton, false);
  assert.equal(mid.next.scrollingToBottom, true);
  assert.equal(mid.next.atBottom, true);

  const near = stepStickyScrollOnScroll(mid.next, { scrollTop: 780, clientHeight: 400, scrollHeight: 1200 });
  assert.equal(near.showButton, false);
  assert.equal(near.next.scrollingToBottom, true);

  const stopped = stepStickyScrollOnScroll(near.next, { scrollTop: 760, clientHeight: 400, scrollHeight: 1200 });
  assert.equal(stopped.next.scrollingToBottom, false);
  assert.equal(stopped.showButton, false);

  const arrived = stepStickyScrollOnScroll(near.next, { scrollTop: 799.5, clientHeight: 400, scrollHeight: 1200 });
  assert.equal(arrived.showButton, false);
  assert.equal(arrived.next.scrollingToBottom, false);
  assert.equal(arrived.next.atBottom, true);

  const interrupted = stepStickyScrollOnScroll(mid.next, { scrollTop: 200, clientHeight: 400, scrollHeight: 1200 });
  assert.equal(interrupted.showButton, true);
  assert.equal(interrupted.next.scrollingToBottom, false);
  assert.equal(interrupted.next.atBottom, false);
});

test("prepending history preserves the visible row unless a newer jump supersedes it", () => {
  const previous = { scrollTop: 40, scrollHeight: 1800 };
  const current = { scrollTop: 40, scrollHeight: 2000, clientHeight: 300 };
  assert.equal(scrollTopAfterPrepend(current, previous, false), 240);
  assert.equal(scrollTopAfterPrepend({ ...current, scrollTop: 1500 }, previous, true), 1700);
  assert.equal(scrollTopAfterPrepend({ ...current, scrollTop: 1700 }, previous, true), null);
  assert.equal(scrollTopAfterPrepend({ ...current, scrollTop: 1480 }, previous, true), null);
});

test("scrollViewportToBottom uses smooth scrollTo when available and falls back to scrollTop", () => {
  let called = null;
  scrollViewportToBottom(
    {
      scrollTop: 0,
      scrollHeight: 900,
      scrollTo(opts) {
        called = opts;
      },
    },
    "smooth",
  );
  assert.deepEqual(called, { top: 900, behavior: "smooth" });

  const fallback = { scrollTop: 0, scrollHeight: 900 };
  scrollViewportToBottom(fallback, "smooth");
  assert.equal(fallback.scrollTop, 900);
});

test("scrollToBottom catches up when content grows within the button threshold during a smooth scroll", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const viewport = {
    style: { overflowAnchor: "auto" },
    scrollTop: 0,
    clientHeight: 300,
    scrollHeight: 900,
    scrollTo({ top }) {
      this.scrollTop = top - this.clientHeight;
    },
  };
  let scroll;
  function Harness() {
    scroll = useStickyBottomScroll({ getViewport: () => viewport });
    return null;
  }
  renderToStaticMarkup(createElement(Harness));

  scroll.scrollToBottom();
  assert.equal(viewport.style.overflowAnchor, "none");
  viewport.scrollHeight += 40;
  scroll.syncBottom();
  assert.equal(viewport.scrollTop, 600);
  t.mock.timers.runAll();
  assert.equal(viewport.scrollTop, 640);
  assert.equal(viewport.style.overflowAnchor, "auto");
});

test("scrollToBottom respects the motion preference on each click and resumes sticky scrolling immediately", (t) => {
  const calls = [];
  const viewport = {
    style: { overflowAnchor: "" },
    scrollTop: 0,
    clientHeight: 300,
    scrollHeight: 900,
    scrollTo: (opts) => calls.push(opts),
  };
  let scroll;
  function Harness() {
    scroll = useStickyBottomScroll({ getViewport: () => viewport });
    return null;
  }
  renderToStaticMarkup(createElement(Harness));

  const media = { matches: false };
  globalThis.window = {
    matchMedia(query) {
      assert.equal(query, "(prefers-reduced-motion: reduce)");
      return media;
    },
  };
  t.after(() => {
    delete globalThis.window;
  });
  scroll.scrollToBottom();
  media.matches = true;
  scroll.scrollToBottom();
  assert.equal(viewport.style.overflowAnchor, "");
  viewport.scrollHeight = 1000;
  scroll.syncBottom();
  assert.deepEqual(calls, [
    { top: 900, behavior: "smooth" },
    { top: 900, behavior: "instant" },
    { top: 1000, behavior: "instant" },
  ]);
});

test("ScrollToBottomButton renders only when visible", () => {
  const noop = () => undefined;
  assert.equal(renderToStaticMarkup(createElement(ScrollToBottomButton, { visible: false, onClick: noop })), "");
  const html = renderToStaticMarkup(createElement(ScrollToBottomButton, { visible: true, onClick: noop }));
  assert.match(html, /<button[^>]*type="button"/);
  assert.match(html, /aria-label="Scroll to end"/);
});

test("ScrollToEndArea renders a relative scrollable wrapper", () => {
  const html = renderToStaticMarkup(createElement(ScrollToEndArea, null, createElement("p", null, "Report body")));
  assert.match(html, /overflow-auto/);
  assert.match(html, /Report body/);
});
