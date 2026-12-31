"use client";

import * as React from "react";

import { useQuery } from "@tanstack/react-query";
import { DownloadIcon, WrapTextIcon } from "lucide-react";
import { toast } from "sonner";

import { JsonBody, MarkupBody } from "@/components/http-code-block";
import { Markdown } from "@/components/markdown";
import { Button } from "@/components/ui/button";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatBytes } from "@/lib/format";
import { queryKeys } from "@/lib/query/keys";
import { cn } from "@/lib/utils";

import {
  canHighlight,
  decodeTail,
  IMAGE_PREVIEW_MAX_BYTES,
  TAIL_PREVIEW_BYTES,
  type WorkspacePreviewKind,
} from "../_state/file-preview";

export function downloadFile(path: string) {
  api
    .workspaceDownload(path)
    .catch((err) => toast.error(t("Download failed: {error}", { error: (err as Error).message })));
}

function DownloadBar({ path }: { path: string }) {
  return (
    <div className="flex justify-end border-t p-3">
      <Button variant="outline" onClick={() => downloadFile(path)}>
        <DownloadIcon /> {t("Download")}
      </Button>
    </div>
  );
}

/** Shown in place of a preview: why there is none, and a download button. */
export function WorkspaceNoPreview({ path, message }: { path: string; message: string }) {
  return (
    <div className="flex flex-1 flex-col items-center justify-center gap-3 p-8 text-center">
      <p className="text-muted-foreground text-sm">{message}</p>
      <Button variant="outline" onClick={() => downloadFile(path)}>
        <DownloadIcon /> {t("Download file")}
      </Button>
    </div>
  );
}

function HighlightedLine({ line, kind }: { line: string; kind: WorkspacePreviewKind }) {
  if (kind === "json") return <JsonBody body={line} />;
  if (kind === "markup") return <MarkupBody body={line} />;
  return line;
}

function splitLines(content: string): string[] {
  const lines = content.replaceAll("\r\n", "\n").split("\n");
  // A final newline ends the last line; it does not start an empty one.
  if (lines.length > 1 && lines.at(-1) === "") lines.pop();
  return lines;
}

/**
 * Read-only view of a text file: markdown rendered, anything else as source
 * with line numbers, JSON and HTML/XML highlighted. A file past the
 * canHighlight limits is shown as one plain block so the page stays responsive.
 * With tail, content is the end of a bigger file: it is shown as one plain
 * block (its line numbers would not be the file's), scrolled to the end.
 */
export function WorkspaceTextPreview({
  content,
  kind,
  tail,
}: {
  content: string;
  kind: WorkspacePreviewKind;
  tail?: { shown: number; total: number };
}) {
  const [wrap, setWrap] = React.useState(true);
  const scrollRef = React.useRef<HTMLDivElement>(null);
  const rich = !tail && canHighlight(content);
  const atEnd = tail !== undefined;

  const shownAtEnd = React.useRef(true);
  React.useEffect(() => {
    const el = scrollRef.current;
    if (atEnd && el && shownAtEnd.current && content) el.scrollTop = el.scrollHeight;
  }, [atEnd, content]);

  if (kind === "markdown" && rich) {
    return (
      <div className="min-h-0 flex-1 overflow-auto p-4">
        <Markdown text={content} />
      </div>
    );
  }

  const wrapLabel = wrap ? t("Disable word wrap") : t("Enable word wrap");
  const whitespace = wrap ? "break-words whitespace-pre-wrap" : "whitespace-pre";
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {!rich && (
        <p className="text-muted-foreground border-b px-4 py-2 text-xs">
          {tail
            ? t("Showing the last {shown} of {total}. Download the file to see all of it.", {
                shown: formatBytes(tail.shown),
                total: formatBytes(tail.total),
              })
            : t("Large file: shown as plain text without line numbers or highlighting.")}
        </p>
      )}
      <div className="relative min-h-0 flex-1">
        <div className="absolute top-2 end-5 z-10 rounded-md border bg-background/95 p-0.5 shadow-xs">
          <Tooltip>
            <TooltipTrigger asChild>
              <Button
                type="button"
                variant="ghost"
                size="icon-xs"
                aria-label={wrapLabel}
                aria-pressed={wrap}
                onClick={() => setWrap((current) => !current)}
              >
                <WrapTextIcon />
              </Button>
            </TooltipTrigger>
            <TooltipContent side="bottom">{wrapLabel}</TooltipContent>
          </Tooltip>
        </div>
        <div
          ref={scrollRef}
          onScroll={(e) => {
            const el = e.currentTarget;
            shownAtEnd.current = el.scrollHeight - el.scrollTop - el.clientHeight < 8;
          }}
          className="absolute inset-0 overflow-auto py-2 font-mono text-xs"
        >
          {rich ? (
            splitLines(content).map((line, index) => (
              <div
                // biome-ignore lint/suspicious/noArrayIndexKey: a line of a file is identified by its line number.
                key={index}
                data-line={index + 1}
                className="grid min-w-0 grid-cols-[3rem_minmax(0,1fr)] leading-relaxed before:sticky before:start-0 before:self-stretch before:border-e before:bg-background before:px-2 before:text-end before:text-muted-foreground/60 before:content-[attr(data-line)]"
              >
                <code className={cn("min-h-[1lh] min-w-0 pe-12 ps-3 [tab-size:4]", whitespace)}>
                  <HighlightedLine line={line} kind={kind} />
                </code>
              </div>
            ))
          ) : (
            <pre className={cn("pe-12 ps-4 leading-relaxed [tab-size:4]", whitespace)}>{content}</pre>
          )}
        </div>
      </div>
    </div>
  );
}

type ImageState =
  | { status: "loading" }
  | { status: "ready"; url: string }
  | { status: "too_large" }
  | { status: "failed"; error: string };

/**
 * An image file, fetched through the authenticated download route into an
 * object URL that is revoked on unmount. Mount it with key={path} so another
 * file starts from a fresh state.
 */
export function WorkspaceImagePreview({ path, size, type }: { path: string; size: number; type: string }) {
  const tooLarge = size > IMAGE_PREVIEW_MAX_BYTES;
  const [state, setState] = React.useState<ImageState>(tooLarge ? { status: "too_large" } : { status: "loading" });

  React.useEffect(() => {
    if (tooLarge) return;
    const controller = new AbortController();
    let url = "";
    api
      .workspaceImage(path, type, IMAGE_PREVIEW_MAX_BYTES, controller.signal)
      .then((blob) => {
        if (controller.signal.aborted) return;
        if (!blob) {
          setState({ status: "too_large" });
          return;
        }
        url = URL.createObjectURL(blob);
        setState({ status: "ready", url });
      })
      .catch((err) => {
        if (!controller.signal.aborted) setState({ status: "failed", error: (err as Error).message });
      });
    return () => {
      controller.abort();
      if (url) URL.revokeObjectURL(url);
    };
  }, [path, type, tooLarge]);

  if (state.status === "loading") {
    return <div className="text-muted-foreground flex flex-1 items-center justify-center text-sm">{t("Loading…")}</div>;
  }
  if (state.status === "too_large") {
    return <WorkspaceNoPreview path={path} message={t("File too large for online preview/editing.")} />;
  }
  if (state.status === "failed") {
    return <WorkspaceNoPreview path={path} message={t("Preview failed: {error}", { error: state.error })} />;
  }
  return (
    <>
      <div className="flex min-h-0 flex-1 items-center justify-center overflow-auto bg-muted/30 p-4">
        {/* biome-ignore lint/performance/noImgElement: an object URL of a workspace file, not a static asset. */}
        <img
          src={state.url}
          alt={path.split("/").pop() ?? path}
          className="max-h-full max-w-full object-contain"
          onError={() => setState({ status: "failed", error: t("This image could not be displayed.") })}
        />
      </div>
      <DownloadBar path={path} />
    </>
  );
}

function tailText(bytes: Uint8Array | null) {
  const text = bytes && decodeTail(bytes);
  return text === null ? null : { text, shown: bytes?.byteLength ?? 0 };
}

/**
 * The end of a text file over the server's 2 MiB read limit, fetched with a
 * Range request, so a long log can still be read where it is newest. A file
 * whose end looks binary gets the download prompt. Mount it with key={path}.
 */
export function WorkspaceTailPreview({ path, size }: { path: string; size: number }) {
  const tailQuery = useQuery({
    queryKey: queryKeys.workspaceTail(path, TAIL_PREVIEW_BYTES),
    queryFn: ({ signal }) => api.workspaceTail(path, TAIL_PREVIEW_BYTES, signal),
    select: tailText,
    gcTime: 0,
  });

  if (tailQuery.isPending) {
    return <div className="text-muted-foreground flex flex-1 items-center justify-center text-sm">{t("Loading…")}</div>;
  }
  if (tailQuery.isError) {
    return (
      <WorkspaceNoPreview path={path} message={t("Preview failed: {error}", { error: tailQuery.error.message })} />
    );
  }
  if (tailQuery.data === null) {
    return <WorkspaceNoPreview path={path} message={t("File too large for online preview/editing.")} />;
  }
  return (
    <>
      <WorkspaceTextPreview
        content={tailQuery.data.text}
        kind="text"
        tail={{ shown: tailQuery.data.shown, total: size }}
      />
      <DownloadBar path={path} />
    </>
  );
}
