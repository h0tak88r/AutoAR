"use client";

import { useEffect } from "react";

import { usePathname } from "next/navigation";

import { create } from "zustand";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { t } from "@/i18n";

interface Question {
  open: boolean;
  name: string;
  from: Element | null; // what had the focus gets it back
  answer: (yes: boolean) => void;
}

export const useQuestion = create<Question>(() => ({ open: false, name: "", from: null, answer: () => undefined }));

// confirmDelete asks whether to delete name, in the engine's own dialog. A list whose
// bin deletes what a person made asks this first.
export function confirmDelete(name: string): Promise<boolean> {
  useQuestion.getState().answer(false);
  return new Promise((resolve) => {
    useQuestion.setState({
      open: true,
      name,
      from: document.activeElement,
      answer: (yes) => {
        useQuestion.setState({ open: false });
        resolve(yes);
      },
    });
  });
}

// ConfirmDelete is that dialog, once for all pages.
export function ConfirmDelete() {
  const { open, name, from, answer } = useQuestion();
  const pathname = usePathname();
  // biome-ignore lint/correctness/useExhaustiveDependencies: a question ends with the page that asked it
  useEffect(() => () => useQuestion.getState().answer(false), [pathname]);

  return (
    <AlertDialog open={open} onOpenChange={(next) => !next && answer(false)}>
      <AlertDialogContent
        onCloseAutoFocus={(event) => {
          event.preventDefault();
          if (from instanceof HTMLElement) from.focus();
        }}
      >
        <AlertDialogHeader>
          <AlertDialogTitle className="line-clamp-3 [overflow-wrap:anywhere]">
            {t('Delete "{name}"?', { name })}
          </AlertDialogTitle>
          <AlertDialogDescription>{t("This action cannot be undone.")}</AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
          <AlertDialogAction variant="destructive" onClick={() => answer(true)}>
            {t("Delete")}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
