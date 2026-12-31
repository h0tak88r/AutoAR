"use client";

import * as React from "react";

import { LibraryIcon, PlusIcon, SaveIcon, Settings2Icon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import {
  initialTaskTemplateControlsState,
  taskTemplateControlsReducer,
  templateApplyNeedsConfirm,
} from "@/components/_state/task-template-controls.reducer";
import {
  initialTaskTemplateManagerState,
  type TemplateDraft,
  type TemplateSeed,
  taskTemplateManagerReducer,
} from "@/components/_state/task-template-manager.reducer";
import { AssetInterceptRulesEditor } from "@/components/asset-intercept-rules-editor";
import { ProgramPicker } from "@/components/program-picker";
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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Combobox,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxInput,
  ComboboxItem,
  ComboboxList,
} from "@/components/ui/combobox";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { AssetInterceptRuleInput, HuntProgramRef, TaskTemplate } from "@/lib/types";
import { cn } from "@/lib/utils";

export type TaskTemplateDrafts = {
  newDraft: TemplateDraft | null;
  seedDraft: { key: string; draft: TemplateDraft } | null;
};

interface TaskTemplateManagerProps {
  drafts: React.RefObject<TaskTemplateDrafts>;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  templates: TaskTemplate[];
  seed: TemplateSeed | null;
  onCreated: (template: TaskTemplate) => void;
  onUpdated: (template: TaskTemplate) => void;
  onDeleted: (id: number) => void;
}

function TaskTemplateManager({
  drafts,
  open,
  onOpenChange,
  templates,
  seed,
  onCreated,
  onUpdated,
  onDeleted,
}: TaskTemplateManagerProps) {
  const [state, dispatch] = React.useReducer(taskTemplateManagerReducer, initialTaskTemplateManagerState);
  const { selectedID, draft } = state.editor;
  const activeSeed = React.useRef("");
  const { categories, deleteOpen } = state;
  const saving = state.requests.save.pending;
  const deleting = state.requests.delete.pending;
  const wasOpen = React.useRef(false);

  React.useEffect(() => {
    if (!open) return;
    api
      .taskCategories()
      .then((loaded) => dispatch({ type: "categoriesLoaded", categories: loaded }))
      .catch(() => dispatch({ type: "categoriesLoaded", categories: [] }));
  }, [open]);

  React.useEffect(() => {
    if (open && !wasOpen.current) {
      activeSeed.current = seed ? JSON.stringify(seed) : "";
      dispatch({ type: "managerOpened", seed, templates });
      if (seed && drafts.current.seedDraft?.key === activeSeed.current)
        dispatch({ type: "draftChanged", patch: drafts.current.seedDraft.draft });
      if (!seed && drafts.current.newDraft) {
        dispatch({ type: "newStarted" });
        dispatch({ type: "draftChanged", patch: drafts.current.newDraft });
      }
    }
    wasOpen.current = open;
  }, [open, seed, templates, drafts]);

  const stashDraft = () => {
    if (selectedID != null) return;
    if (activeSeed.current) {
      drafts.current.seedDraft = { key: activeSeed.current, draft };
      return;
    }
    drafts.current.newDraft =
      draft.name.trim() ||
      draft.description.trim() ||
      draft.goal.trim() ||
      draft.categoryID != null ||
      draft.interceptRules.length ||
      draft.program
        ? draft
        : null;
  };
  const changeOpen = (next: boolean) => {
    if (!next) stashDraft();
    onOpenChange(next);
  };

  const selectTemplate = (template: TaskTemplate) => {
    stashDraft();
    activeSeed.current = "";
    dispatch({ type: "templateSelected", template });
  };

  const startNew = () => {
    stashDraft();
    activeSeed.current = "";
    dispatch({ type: "newStarted" });
    if (drafts.current.newDraft) dispatch({ type: "draftChanged", patch: drafts.current.newDraft });
  };

  async function save() {
    const input = {
      name: draft.name.trim(),
      description: draft.description.trim(),
      goal: draft.goal.trim(),
      category_id: draft.categoryID,
      intercept_rules: draft.interceptRules
        .map((r) => ({ ...r, pattern: r.pattern.trim() }))
        .filter((r) => r.pattern !== ""),
      program: draft.program,
    };
    if (!input.name || !(input.description || input.program) || !input.goal) {
      toast.error(t("Fill in the template name, description, and goal"));
      return;
    }
    const submitted = state.editor;
    const submittedSeed = activeSeed.current;
    stashDraft();
    dispatch({ type: "request/started", key: "save" });
    try {
      if (selectedID == null) {
        const created = await api.createTaskTemplate(input);
        // A pending save must not clear a different or subsequently edited draft.
        if (submittedSeed) {
          if (drafts.current.seedDraft?.key === submittedSeed && drafts.current.seedDraft.draft === submitted.draft)
            drafts.current.seedDraft = null;
        } else if (drafts.current.newDraft === submitted.draft) drafts.current.newDraft = null;
        onCreated(created);
        dispatch({ type: "templateCreated", template: created, submitted });
        toast.success(t("Template created"));
      } else {
        const updated = await api.updateTaskTemplate(selectedID, input);
        onUpdated(updated);
        dispatch({ type: "templateUpdated", template: updated, submitted });
        toast.success(t("Template updated"));
      }
    } catch (error) {
      toast.error(t("Save failed: {error}", { error: (error as Error).message }));
    } finally {
      dispatch({ type: "request/finished", key: "save" });
    }
  }

  async function remove() {
    if (selectedID == null) return;
    const deletedID = selectedID;
    dispatch({ type: "request/started", key: "delete" });
    try {
      await api.deleteTaskTemplate(deletedID);
      onDeleted(deletedID);
      dispatch({ type: "templateDeleted", id: deletedID, templates });
      toast.success(t("Template deleted"));
    } catch (error) {
      toast.error(t("Delete failed: {error}", { error: (error as Error).message }));
    } finally {
      dispatch({ type: "request/finished", key: "delete" });
    }
  }

  let saveLabel = saving ? t("Saving") : t("Save changes");
  if (!saving && selectedID == null) saveLabel = t("Create template");

  return (
    <>
      <Sheet open={open} onOpenChange={changeOpen}>
        <SheetContent className="grid h-full w-full! max-w-none! grid-rows-[auto_minmax(0,1fr)_auto] gap-0 overflow-hidden p-0 sm:w-[48rem]! sm:max-w-[48rem]!">
          <SheetHeader className="border-b px-6 py-5">
            <SheetTitle>{t("AutoAi run template management")}</SheetTitle>
            <SheetDescription>
              {t(
                "Templates store the program, description, goal, category, and AutoAi run-level intercept/allow rules; edits do not affect already-created runs.",
              )}
            </SheetDescription>
          </SheetHeader>
          <div className="grid min-h-0 overflow-y-auto lg:grid-cols-[15rem_minmax(0,1fr)] lg:overflow-hidden">
            <div className="flex min-h-0 flex-col border-b p-3 lg:border-e lg:border-b-0">
              <Button type="button" variant="outline" className="w-full" onClick={startNew}>
                <PlusIcon data-icon="inline-start" />
                {t("Create template")}
              </Button>
              <ScrollArea className="mt-2 max-h-44 lg:max-h-none lg:flex-1">
                <div className="flex flex-col gap-1 pe-2">
                  {templates.length === 0 && (
                    <p className="px-2 py-6 text-center text-muted-foreground text-sm">{t("No templates yet")}</p>
                  )}
                  {templates.map((template) => (
                    <button
                      key={template.id}
                      type="button"
                      className={cn(
                        "min-w-0 rounded-md px-2.5 py-2 text-start transition-colors",
                        selectedID === template.id ? "bg-accent text-accent-foreground" : "hover:bg-accent/50",
                      )}
                      onClick={() => selectTemplate(template)}
                    >
                      <span className="flex items-center gap-1.5">
                        <span className="truncate font-medium text-sm">{template.name}</span>
                        {template.builtin && (
                          <Badge variant="outline" className="px-1.5 py-0">
                            {t("Built-in")}
                          </Badge>
                        )}
                      </span>
                      <span className="block truncate text-muted-foreground text-xs">
                        {template.description || template.program?.name}
                      </span>
                    </button>
                  ))}
                </div>
              </ScrollArea>
            </div>
            <ScrollArea className="min-h-0">
              <FieldGroup className="p-6">
                <Field>
                  <FieldLabel htmlFor="task-template-name">{t("Template name")}</FieldLabel>
                  <Input
                    id="task-template-name"
                    value={draft.name}
                    maxLength={120}
                    placeholder={t("e.g. External web penetration testing")}
                    onChange={(event) => dispatch({ type: "draftChanged", patch: { name: event.target.value } })}
                  />
                </Field>
                <ProgramPicker
                  program={draft.program}
                  onChange={(program) => dispatch({ type: "draftChanged", patch: { program } })}
                />
                <Field>
                  <FieldLabel htmlFor="task-template-description">{t("Description")}</FieldLabel>
                  <Textarea
                    id="task-template-description"
                    className="min-h-28"
                    value={draft.description}
                    placeholder={t("Test target and background")}
                    onChange={(event) => dispatch({ type: "draftChanged", patch: { description: event.target.value } })}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="task-template-goal">{t("Goal")}</FieldLabel>
                  <Textarea
                    id="task-template-goal"
                    className="min-h-28"
                    value={draft.goal}
                    placeholder={t("Goals the AutoAi run needs to achieve")}
                    onChange={(event) => dispatch({ type: "draftChanged", patch: { goal: event.target.value } })}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="task-template-category">{t("AutoAi run category")}</FieldLabel>
                  <NativeSelect
                    id="task-template-category"
                    className="w-full"
                    value={draft.categoryID == null ? "" : String(draft.categoryID)}
                    onChange={(event) =>
                      dispatch({
                        type: "draftChanged",
                        patch: { categoryID: event.target.value === "" ? null : Number(event.target.value) },
                      })
                    }
                  >
                    <NativeSelectOption value="">{t("Uncategorized")}</NativeSelectOption>
                    {categories.map((c) => (
                      <NativeSelectOption key={c.id} value={String(c.id)}>
                        {c.name}
                      </NativeSelectOption>
                    ))}
                  </NativeSelect>
                  <FieldDescription>
                    {t("This category is prefilled when the template is applied (still editable).")}
                  </FieldDescription>
                </Field>
                <Field>
                  <FieldLabel>{t("AutoAi run-level intercept / allow rules")}</FieldLabel>
                  <AssetInterceptRulesEditor
                    value={draft.interceptRules}
                    onChange={(rules) => dispatch({ type: "draftChanged", patch: { interceptRules: rules } })}
                  />
                  <FieldDescription>
                    {t(
                      "These AutoAi run-level rules are prefilled when the template is applied (intercept/allow, effective only for new runs, never global).",
                    )}
                  </FieldDescription>
                </Field>
              </FieldGroup>
            </ScrollArea>
          </div>
          <SheetFooter className="border-t px-6 py-4 sm:flex-row sm:items-center">
            {selectedID != null && (
              <Button
                type="button"
                variant="destructive"
                className="sm:me-auto"
                onClick={() => dispatch({ type: "deleteOpenChanged", open: true })}
              >
                <Trash2Icon data-icon="inline-start" />
                {t("Delete template")}
              </Button>
            )}
            <Button type="button" variant="outline" onClick={() => changeOpen(false)}>
              {t("Close")}
            </Button>
            <Button type="button" disabled={saving} onClick={() => void save()}>
              {saving ? <Spinner data-icon="inline-start" /> : <SaveIcon data-icon="inline-start" />}
              {saveLabel}
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>
      <AlertDialog
        open={deleteOpen}
        onOpenChange={(nextOpen) => dispatch({ type: "deleteOpenChanged", open: nextOpen })}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t('Delete template "{name}"?', { name: draft.name || t("Untitled template") })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("AutoAi runs already created from this template are not affected.")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={deleting}
              onClick={(event) => {
                event.preventDefault();
                void remove();
              }}
            >
              {deleting && <Spinner data-icon="inline-start" />}
              {deleting ? t("Deleting") : t("Delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}

interface TaskTemplateControlsProps {
  drafts: React.RefObject<TaskTemplateDrafts>;
  description: string;
  goal: string;
  categoryID?: number;
  interceptRules?: AssetInterceptRuleInput[];
  program: HuntProgramRef | null;
  selectedTemplateID: number | null;
  onSelectedTemplateIDChange: (id: number | null) => void;
  onApply: (template: TaskTemplate) => void;
  portalContainer?: React.RefObject<HTMLElement | null>;
}

export function TaskTemplateControls({
  drafts,
  description,
  goal,
  categoryID,
  interceptRules,
  program,
  selectedTemplateID,
  onSelectedTemplateIDChange,
  onApply,
  portalContainer,
}: TaskTemplateControlsProps) {
  const [state, dispatch] = React.useReducer(taskTemplateControlsReducer, initialTaskTemplateControlsState);
  const { items: templates, loading } = state.templates;
  const { inputValue: templateInputValue, pending: pendingTemplate } = state.picker;
  const { open: managerOpen, seed: managerSeed } = state.manager;

  const loadTemplates = React.useCallback(async () => {
    dispatch({ type: "list/loadStarted" });
    try {
      dispatch({ type: "list/loaded", items: await api.taskTemplates() });
    } catch (error) {
      dispatch({ type: "list/loaded", items: [] });
      toast.error(t("Failed to load templates: {error}", { error: (error as Error).message }));
    } finally {
      dispatch({ type: "list/loadFinished" });
    }
  }, []);

  React.useEffect(() => {
    void loadTemplates();
  }, [loadTemplates]);

  const selectedTemplate = React.useMemo(
    () => templates.find((template) => template.id === selectedTemplateID) ?? null,
    [selectedTemplateID, templates],
  );

  React.useEffect(() => {
    dispatch({ type: "inputValueChanged", value: selectedTemplate?.name ?? "" });
  }, [selectedTemplate]);

  const applyTemplate = (template: TaskTemplate) => {
    onApply(template);
    onSelectedTemplateIDChange(template.id);
    dispatch({ type: "confirmClosed" });
  };

  const chooseTemplate = (template: TaskTemplate | null) => {
    if (!template) {
      dispatch({ type: "inputValueChanged", value: "" });
      onSelectedTemplateIDChange(null);
      return;
    }
    dispatch({ type: "inputValueChanged", value: template.name });
    if (templateApplyNeedsConfirm({ description, goal, categoryID, interceptRules }, template)) {
      dispatch({ type: "confirmRequested", template });
      return;
    }
    applyTemplate(template);
  };

  const deleteTemplate = (id: number) => {
    dispatch({ type: "templateRemoved", id });
    if (selectedTemplateID === id) onSelectedTemplateIDChange(null);
  };

  let pickerPlaceholder = loading ? t("Loading templates") : t("No AutoAi run templates yet");
  if (!loading && templates.length > 0) pickerPlaceholder = t("Search and select an AutoAi run template");

  return (
    <>
      <Field>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <FieldLabel htmlFor="task-template-picker">{t("AutoAi run template")}</FieldLabel>
          <div className="flex flex-wrap gap-2">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => dispatch({ type: "managerOpened", seed: null })}
            >
              <Settings2Icon data-icon="inline-start" />
              {t("Manage templates")}
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              disabled={!(description.trim() || program) || !goal.trim()}
              onClick={() =>
                dispatch({
                  type: "managerOpened",
                  seed: {
                    description,
                    goal,
                    categoryID: categoryID ?? null,
                    interceptRules: interceptRules ?? [],
                    program,
                  },
                })
              }
            >
              <SaveIcon data-icon="inline-start" />
              {t("Save as template")}
            </Button>
          </div>
        </div>
        <Combobox
          items={templates}
          itemToStringLabel={(template) => template.name}
          itemToStringValue={(template) => String(template.id)}
          inputValue={templateInputValue}
          onInputValueChange={(value) => dispatch({ type: "inputValueChanged", value })}
          value={selectedTemplate}
          onValueChange={chooseTemplate}
        >
          <ComboboxInput
            id="task-template-picker"
            className="w-full"
            placeholder={pickerPlaceholder}
            disabled={loading || templates.length === 0}
            showClear
          />
          <ComboboxContent portalContainer={portalContainer}>
            <ComboboxEmpty>{t("No matching templates")}</ComboboxEmpty>
            <ComboboxList>
              {(template) => (
                <ComboboxItem key={template.id} value={template}>
                  <LibraryIcon />
                  <div className="min-w-0 flex-1">
                    <p className="flex items-center gap-1.5">
                      <span className="truncate font-medium text-sm">{template.name}</span>
                      {template.builtin && (
                        <Badge variant="outline" className="px-1.5 py-0">
                          {t("Built-in")}
                        </Badge>
                      )}
                    </p>
                    {(template.description || template.program) && (
                      <p className="truncate text-muted-foreground text-xs">
                        {template.description || template.program?.name}
                      </p>
                    )}
                  </div>
                </ComboboxItem>
              )}
            </ComboboxList>
          </ComboboxContent>
        </Combobox>
        <FieldDescription>
          {t(
            "Selecting copies the template's program, description, goal, category, and AutoAi run-level rules; no link to the template is kept.",
          )}
        </FieldDescription>
      </Field>

      <AlertDialog
        open={pendingTemplate != null}
        onOpenChange={(open) => {
          if (open) return;
          dispatch({ type: "confirmDismissed", inputValue: selectedTemplate?.name ?? "" });
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('Use template "{name}"?', { name: pendingTemplate?.name ?? "" })}</AlertDialogTitle>
            <AlertDialogDescription>
              {t(
                "The description, goal, category, and AutoAi run-level rules already filled in will be replaced by the template's saved values. Built-in templates are seeded without rules: if the template's saved rule list is empty, any allow or block rules entered will be removed. Review the rules after selecting.",
              )}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction onClick={() => pendingTemplate && applyTemplate(pendingTemplate)}>
              {t("Overwrite and use")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <TaskTemplateManager
        drafts={drafts}
        open={managerOpen}
        onOpenChange={(open) => dispatch({ type: "managerOpenChanged", open })}
        templates={templates}
        seed={managerSeed}
        onCreated={(template) => dispatch({ type: "templateUpserted", template })}
        onUpdated={(template) => dispatch({ type: "templateUpserted", template })}
        onDeleted={deleteTemplate}
      />
    </>
  );
}
