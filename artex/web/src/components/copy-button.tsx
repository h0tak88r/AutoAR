"use client";

import * as React from "react";

import { CheckIcon, CopyIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { cn, copyText } from "@/lib/utils";

type CopyButtonProps = {
  // text to copy; empty disables the button.
  text: string | null | undefined;
  // toast message shown after a successful copy, defaults to "Copied".
  successMessage?: string;
  label?: React.ReactNode;
  size?: React.ComponentProps<typeof Button>["size"];
  variant?: React.ComponentProps<typeof Button>["variant"];
  className?: string;
};

// CopyButton is the shared "copy to clipboard" button: built-in success/failure feedback, and in non-secure HTTP
// contexts it degrades automatically (see copyText).
export function CopyButton({
  text,
  successMessage = t("Copied"),
  label = t("Copy"),
  size = "sm",
  variant = "outline",
  className,
}: CopyButtonProps) {
  const [copiedText, setCopiedText] = React.useState<string | null>(null);
  const attempt = React.useRef(0);
  const timer = React.useRef<ReturnType<typeof setTimeout> | null>(null);

  React.useEffect(() => {
    return () => {
      attempt.current++;
      if (timer.current) clearTimeout(timer.current);
    };
  }, []);

  async function handleCopy() {
    if (!text) return;
    const id = ++attempt.current;
    const ok = await copyText(text);
    // A slower clipboard write must not replace feedback from a newer click.
    if (id !== attempt.current) return;
    if (timer.current) clearTimeout(timer.current);
    setCopiedText(ok ? text : null);
    if (ok) {
      toast.success(successMessage);
      timer.current = setTimeout(() => setCopiedText(null), 1500);
    } else {
      toast.error(t("Copy failed; select the text manually to copy"));
    }
  }

  return (
    <Button type="button" size={size} variant={variant} className={cn(className)} disabled={!text} onClick={handleCopy}>
      {copiedText !== null && copiedText === text ? <CheckIcon /> : <CopyIcon />}
      {label}
    </Button>
  );
}
