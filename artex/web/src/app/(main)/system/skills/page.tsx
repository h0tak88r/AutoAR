"use client";

import * as React from "react";

import { type Query, useMutation, useQueries, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangleIcon,
  ChevronRightIcon,
  FilePlusIcon,
  FileTextIcon,
  FolderIcon,
  FolderOpenIcon,
  FolderPlusIcon,
  PlusIcon,
  Trash2Icon,
  UploadIcon,
} from "lucide-react";
import { toast } from "sonner";

import { ReadErrorNotice } from "@/components/read-error-notice";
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
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { useCurrentUser } from "@/hooks/use-current-user";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import { refreshQueries, writeQueryData } from "@/lib/query/client";
import { type ReadState, watchFreshRead } from "@/lib/query/fresh-read";
import { queryKeys } from "@/lib/query/keys";
import { retryToast, useReadState } from "@/lib/query/use-fresh-read";
import { canOpen, isAdmin } from "@/lib/roles";
import type { MissingSkill, SkillItem } from "@/lib/types";
import { cn } from "@/lib/utils";

import {
  type Creating,
  initialSkillsPageState,
  type PendingDelete,
  type Selected,
  skillsPageReducer,
} from "./_state/skills-page.reducer";

const NO_SKILLS: SkillItem[] = [];

// ── Tree node ──────────────────────────────────────────────────────────────
interface TreeNode {
  name: string;
  path: string; // relative to skill root, dirs WITHOUT trailing slash
  type: "file" | "dir";
  children: TreeNode[];
}

// Backend returns dirs as "scripts/" (trailing slash) and files as "scripts/a.py".
function buildTree(entries: string[]): TreeNode[] {
  const root: TreeNode[] = [];
  const dirMap = new Map<string, TreeNode>();

  function ensureDir(dirPath: string, parentNodes: TreeNode[]): TreeNode[] {
    if (dirMap.has(dirPath)) return dirMap.get(dirPath)!.children;
    const parts = dirPath.split("/");
    let nodes = root;
    let cur = "";
    for (const part of parts) {
      cur = cur ? `${cur}/${part}` : part;
      if (!dirMap.has(cur)) {
        const d: TreeNode = { name: part, path: cur, type: "dir", children: [] };
        nodes.push(d);
        dirMap.set(cur, d);
      }
      nodes = dirMap.get(cur)!.children;
    }
    return nodes;
  }

  for (const entry of [...entries].sort()) {
    if (entry.endsWith("/")) {
      // Explicit directory entry — ensure the node exists (may already be created)
      ensureDir(entry.slice(0, -1), root);
    } else {
      // File — ensure parent dirs exist, then push file node
      const parts = entry.split("/");
      let nodes = root;
      let cur = "";
      for (let i = 0; i < parts.length - 1; i++) {
        cur = cur ? `${cur}/${parts[i]}` : parts[i];
        if (!dirMap.has(cur)) {
          const d: TreeNode = { name: parts[i], path: cur, type: "dir", children: [] };
          nodes.push(d);
          dirMap.set(cur, d);
        }
        nodes = dirMap.get(cur)!.children;
      }
      const fname = parts[parts.length - 1];
      if (fname) nodes.push({ name: fname, path: entry, type: "file", children: [] });
    }
  }
  sortNodes(root);
  return root;
}

// sortNodes orders every level like a file explorer: directories before files,
// then case-insensitive by name. Recurses into children.
function sortNodes(nodes: TreeNode[]): void {
  nodes.sort((a, b) => {
    if (a.type !== b.type) return a.type === "dir" ? -1 : 1;
    return a.name.localeCompare(b.name, undefined, { sensitivity: "base" });
  });
  for (const n of nodes) {
    if (n.children.length > 0) sortNodes(n.children);
  }
}

// ── Overview (empty-state) ──────────────────────────────────────────────────
// Shown when nothing is selected: a library-wide snapshot from data already loaded
// (the skill list carries per-skill usage; missing is fetched alongside). No extra
// requests — this is pure aggregation over props.
function SkillsOverview({
  skills,
  missing,
  onSelect,
}: {
  skills: SkillItem[];
  missing: MissingSkill[];
  onSelect: (name: string) => void;
}) {
  const admin = isAdmin(useCurrentUser().role);
  const agg = React.useMemo(() => {
    const totalCalls = skills.reduce((n, s) => n + s.calls, 0);
    const used = skills.filter((s) => s.calls > 0);
    const ranked = [...used].sort((a, b) => b.calls - a.calls);
    const neverUsed = skills.filter((s) => s.calls === 0);
    const recent = skills
      .filter((s) => s.last_used)
      .sort((a, b) => (a.last_used! < b.last_used! ? 1 : -1))
      .slice(0, 6);
    const missingCalls = missing.reduce((n, m) => n + m.calls, 0);
    return {
      totalCalls,
      usedCount: used.length,
      ranked,
      topCalls: ranked[0]?.calls ?? 0,
      neverUsed,
      recent,
      missingCalls,
    };
  }, [skills, missing]);

  if (skills.length === 0) {
    return (
      <div className="flex h-full items-center justify-center">
        <p className="text-sm text-muted-foreground">
          {admin
            ? t('No skills yet — click "Create" or "Upload archive" on the left to get started')
            : t("(no Skills)")}
        </p>
      </div>
    );
  }

  const stats: { label: string; value: React.ReactNode; hint?: string }[] = [
    { label: t("Total skills"), value: skills.length, hint: t("{count} have been called", { count: agg.usedCount }) },
    { label: t("Total calls"), value: agg.totalCalls },
    {
      label: t("Unused"),
      value: agg.neverUsed.length,
      hint: agg.neverUsed.length > 0 ? t("never loaded by any agent") : t("all used"),
    },
    {
      label: t("Missed calls"),
      value: agg.missingCalls,
      hint: missing.length > 0 ? t("{count} missing skills", { count: missing.length }) : t("none"),
    },
  ];

  return (
    <div className="mx-auto w-full max-w-3xl space-y-6">
      <div>
        <h2 className="text-base font-semibold">{t("Skill library overview")}</h2>
        <p className="text-muted-foreground text-sm">
          {t(
            "Select a skill on the left to view details and call history, or get a quick picture of overall usage here.",
          )}
        </p>
      </div>

      {/* stat cards */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {stats.map((s) => (
          <div key={s.label} className="rounded-lg border p-3">
            <p className="text-2xl font-semibold tabular-nums">{s.value}</p>
            <p className="text-xs font-medium">{s.label}</p>
            {s.hint && <p className="text-muted-foreground mt-0.5 text-[11px]">{s.hint}</p>}
          </div>
        ))}
      </div>

      {/* call ranking */}
      <div className="space-y-2">
        <Label className="text-xs text-muted-foreground">{t("Call ranking")}</Label>
        {agg.ranked.length === 0 ? (
          <p className="text-muted-foreground rounded-lg border border-dashed p-4 text-center text-xs">
            {t("No skill call records yet.")}
          </p>
        ) : (
          <div className="space-y-1.5">
            {agg.ranked.slice(0, 8).map((s) => (
              <button
                key={s.name}
                type="button"
                onClick={() => onSelect(s.name)}
                className="group flex w-full items-center gap-3 rounded-md px-2 py-1.5 text-start hover:bg-muted"
              >
                <span className="w-40 shrink-0 truncate font-mono text-xs" title={s.name}>
                  {s.name}
                </span>
                <span className="relative h-2 flex-1 overflow-hidden rounded-full bg-muted">
                  <span
                    className="absolute inset-y-0 start-0 rounded-full bg-primary/70"
                    style={{ width: `${agg.topCalls > 0 ? (s.calls / agg.topCalls) * 100 : 0}%` }}
                  />
                </span>
                <span className="w-16 shrink-0 text-end text-xs tabular-nums text-muted-foreground">
                  {t("{count} calls", { count: s.calls })}
                </span>
              </button>
            ))}
          </div>
        )}
      </div>

      <div className="grid gap-6 sm:grid-cols-2">
        {/* recent calls */}
        <div className="space-y-2">
          <Label className="text-xs text-muted-foreground">{t("Recent calls")}</Label>
          {agg.recent.length === 0 ? (
            <p className="text-muted-foreground text-xs">{t("No records yet.")}</p>
          ) : (
            <div className="space-y-1">
              {agg.recent.map((s) => (
                <button
                  key={s.name}
                  type="button"
                  onClick={() => onSelect(s.name)}
                  className="flex w-full items-center gap-2 rounded px-1.5 py-1 text-start hover:bg-muted"
                >
                  <span className="min-w-0 flex-1 truncate font-mono text-xs" title={s.name}>
                    {s.name}
                  </span>
                  <span className="shrink-0 text-[11px] tabular-nums text-muted-foreground">
                    {formatShortDateTime(s.last_used, { seconds: false, empty: t("Never called") })}
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>

        {/* unused (candidates for cleanup / exposure) */}
        <div className="space-y-2">
          <Label className="text-xs text-muted-foreground">
            {t("Unused skills")}
            {agg.neverUsed.length > 0 && <span className="ms-1 font-normal"> ({agg.neverUsed.length})</span>}
          </Label>
          {agg.neverUsed.length === 0 ? (
            <p className="text-muted-foreground text-xs">{t("All skills have been called.")}</p>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {agg.neverUsed.map((s) => (
                <button key={s.name} type="button" onClick={() => onSelect(s.name)} title={s.name}>
                  <Badge
                    variant="outline"
                    className="max-w-[12rem] cursor-pointer truncate font-mono text-xs font-normal hover:bg-muted"
                  >
                    {s.name}
                  </Badge>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

// ── Page ──────────────────────────────────────────────────────────────────
const VISIBILITY_TOAST = "skill-visibility-failed";

function readPending(query: { isError: boolean; error: Error | null; refetch: () => Promise<unknown> }) {
  return query.isError ? (
    <ReadErrorNotice error={query.error} onRetry={() => void query.refetch()} />
  ) : (
    <p className="text-xs text-muted-foreground">{t("Loading…")}</p>
  );
}

export default function SkillsPage() {
  const { role } = useCurrentUser();
  const admin = isAdmin(role);
  const seesMcp = canOpen("/system/mcp", role);
  const [state, dispatch] = React.useReducer(skillsPageReducer, initialSkillsPageState);
  const { expanded, selected, editor, inlineCreate, newSkill, detailMcps, pendingDelete } = state;

  // file editor
  const { content: fileContent, dirty } = editor;

  // inline create — using a ref to avoid stale closure in onBlur
  const { creating, name: newEntryName } = inlineCreate;
  const inlineRef = React.useRef<HTMLInputElement>(null);
  // cancelRef prevents onBlur from committing when Escape was pressed
  const cancelRef = React.useRef(false);

  // new skill dialog
  const { open: newOpen, form: newSkillForm } = newSkill;
  const {
    name: newName,
    desc: newDesc,
    license: newLicense,
    compat: newCompat,
    inst: newInst,
    mcps: newMcps,
    visibility: newVisibility,
  } = newSkillForm;
  const uploadRef = React.useRef<HTMLInputElement>(null);

  // ── Data ──────────────────────────────────────────────────────────────────
  const queryClient = useQueryClient();
  const agentsQuery = useQuery({ queryKey: queryKeys.agents(), queryFn: api.agents });
  const agents = agentsQuery.data ?? [];
  const mcpQuery = useQuery({ queryKey: queryKeys.mcpServers(), queryFn: api.mcpServers, enabled: seesMcp });
  const mcpOptions = mcpQuery.data ?? [];
  const missing = useQuery({ queryKey: queryKeys.missingSkills(), queryFn: () => api.missingSkills() }).data ?? [];
  const skillsQuery = useQuery({ queryKey: queryKeys.skills(), queryFn: api.skills });
  const skills = skillsQuery.data ?? NO_SKILLS;
  const skillsRead = useReadState(queryKeys.skills());
  const skillsFresh = skillsRead.fresh;
  const visibility = useQueries({
    queries: skills.map((s) => ({
      queryKey: queryKeys.skillVisibility(s.name),
      queryFn: () => api.skillVisibility(s.name),
    })),
    combine: (results) => Object.fromEntries(skills.map((s, i) => [s.name, results[i]?.data ?? []])),
  });
  const [visibilityRead, setVisibilityRead] = React.useState<Record<string, ReadState>>({});
  const [visibilityFailed, setVisibilityFailed] = React.useState<Record<string, string>>({});
  React.useEffect(() => {
    const watch = watchFreshRead(
      queryClient,
      queryKeys.skillVisibilityAll(),
      {
        onChange: (key, read) => {
          const name = String(key[1]);
          setVisibilityRead((current) => ({ ...current, [name]: read }));
          if (read.fresh) {
            setVisibilityFailed((current) => Object.fromEntries(Object.entries(current).filter(([k]) => k !== name)));
          }
        },
        onFailed: (key, error) => setVisibilityFailed((current) => ({ ...current, [String(key[1])]: error.message })),
      },
      { exact: false },
    );
    return () => {
      watch.stop();
      toast.dismiss(VISIBILITY_TOAST);
    };
  }, [queryClient]);
  const failedSkills = skills.filter((s) => visibilityFailed[s.name] !== undefined).map((s) => s.name);
  const failedNames = failedSkills.join("\n");
  const visibilityFailure = failedSkills.map((name) => `${name}: ${visibilityFailed[name]}`).join("; ");
  React.useEffect(() => {
    if (!visibilityFailure) {
      toast.dismiss(VISIBILITY_TOAST);
      return;
    }
    const failed = {
      queryKey: queryKeys.skillVisibilityAll(),
      predicate: (query: Query) => failedNames.split("\n").includes(String(query.queryKey[1])),
    };
    retryToast(VISIBILITY_TOAST, visibilityFailure, async () => {
      await queryClient.cancelQueries(failed);
      await queryClient.refetchQueries(failed);
    });
  }, [visibilityFailure, failedNames, queryClient]);
  const canToggleVisibility = (skillName: string, on: boolean) =>
    on ? !!visibilityRead[skillName]?.seen : !!visibilityRead[skillName]?.fresh && skillsFresh;

  // Call stats: counts/last-used come back with api.skills(); selecting a skill fetches its
  // recent call details. missing = skills invoked by name that do not exist (wanted but absent).
  const detailSkill = selected?.path === null ? selected.skill : null;
  const usageQuery = useQuery({
    queryKey: queryKeys.skillUsage(detailSkill ?? "", 20),
    queryFn: () => api.skillUsage(detailSkill ?? "", 20),
    enabled: detailSkill !== null,
  });
  const usageCalls = usageQuery.data ?? [];
  const usageLoading = detailSkill !== null && usageQuery.isPending;

  const openFile = selected?.path != null ? { skill: selected.skill, path: selected.path } : null;
  const fileQuery = useQuery({
    queryKey: queryKeys.readSkillFile(openFile?.skill ?? "", openFile?.path ?? ""),
    queryFn: () => api.readSkillFile(openFile?.skill ?? "", openFile?.path ?? ""),
    enabled: openFile !== null,
    gcTime: 0,
  });

  const reload = () => {
    void refreshQueries(queryClient, { queryKey: queryKeys.skills() });
    void refreshQueries(queryClient, { queryKey: queryKeys.missingSkills() });
    void refreshQueries(queryClient, { queryKey: queryKeys.skillVisibilityAll() });
  };

  // ── Upload a .zip skill ───────────────────────────────────────────────────
  const upload = useMutation({
    mutationFn: async (file: File) => {
      try {
        return await api.uploadSkill(file, false);
      } catch (e) {
        const msg = (e as Error).message;
        // offer overwrite when the skill already exists
        if (!msg.includes("already exists")) throw e;
        if (!window.confirm(`${msg}\n\n${t("Overwrite the skill with the same name?")}`)) return null;
        return api.uploadSkill(file, true);
      }
    },
    onSuccess: (r) => {
      if (!r) return;
      toast.success(t("Skill installed: {name} ({count} files)", { name: r.name, count: r.files }));
      reload();
    },
    onError: (e) => toast.error(t("Upload failed: {error}", { error: e.message })),
    gcTime: 0,
    onSettled: () => {
      upload.reset();
    },
  });
  function onUploadPick(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    e.target.value = ""; // reset so picking the same file again re-fires
    if (f) upload.mutate(f);
  }

  React.useEffect(() => {
    if (creating) {
      // Small timeout so the element is actually in the DOM before focusing
      setTimeout(() => inlineRef.current?.focus(), 20);
    }
  }, [creating]);

  // Sync detail-panel MCP state when the selected skill changes.
  React.useEffect(() => {
    if (!selected || selected.path !== null) return;
    const sk = skills.find((s) => s.name === selected.skill);
    dispatch({ type: "detailMcpsSet", mcps: sk?.mcps ?? [] });
  }, [selected, skills]);

  const [fileLoadedFor, setFileLoadedFor] = React.useState<Selected | null>(null);
  const fileLoading = openFile !== null && fileLoadedFor !== selected;
  const selectedAt = React.useRef(0);
  React.useEffect(() => {
    if (!selected || selected.path === null) {
      dispatch({ type: "fileCleared" });
      return;
    }
    selectedAt.current = Date.now();
    void refreshQueries(queryClient, {
      queryKey: queryKeys.readSkillFile(selected.skill, selected.path),
      exact: true,
    });
  }, [selected, queryClient]);
  React.useEffect(() => {
    if (!selected || selected.path === null || fileQuery.data === undefined) return;
    if (fileLoadedFor === selected || fileQuery.dataUpdatedAt < selectedAt.current) return;
    setFileLoadedFor(selected);
    dispatch({ type: "fileLoaded", content: fileQuery.data });
  }, [selected, fileQuery.data, fileQuery.dataUpdatedAt, fileLoadedFor]);

  // ── Inline create ─────────────────────────────────────────────────────────
  function startCreate(skill: string, inDir: string, kind: "file" | "dir") {
    cancelRef.current = false;
    dispatch({ type: "inlineCreateStarted", skill, inDir, kind });
  }

  // Use a ref snapshot so commitCreate reads the latest creating value
  // without depending on potentially stale closure state.
  const creatingRef = React.useRef<Creating>(null);
  React.useEffect(() => {
    creatingRef.current = creating;
  }, [creating]);
  const newEntryRef = React.useRef("");
  React.useEffect(() => {
    newEntryRef.current = newEntryName;
  }, [newEntryName]);

  async function commitCreate() {
    if (cancelRef.current) {
      cancelRef.current = false;
      return;
    }
    const c = creatingRef.current;
    const name = newEntryRef.current.trim();
    creatingRef.current = null;
    newEntryRef.current = "";
    dispatch({ type: "inlineCreateEnded" });
    if (!c || !name) return;

    const fullPath = c.inDir ? `${c.inDir}/${name}` : name;
    try {
      if (c.kind === "dir") {
        await api.createSkillDir(c.skill, fullPath);
        toast.success(t("Folder created: {path}", { path: fullPath }));
        dispatch({ type: "pathExpanded", skill: c.skill, dirPath: fullPath });
      } else {
        await api.createSkillFile(c.skill, fullPath);
        toast.success(t("File created: {path}", { path: fullPath }));
        dispatch({ type: "selected", selected: { skill: c.skill, path: fullPath } });
        dispatch({ type: "pathExpanded", skill: c.skill, dirPath: c.inDir });
      }
    } catch (e) {
      toast.error(t("Create failed: {error}", { error: (e as Error).message }));
    }
    // Also after a failure: a name that is taken may be missing in an outdated tree.
    reload();
  }

  function cancelCreate() {
    cancelRef.current = true;
    creatingRef.current = null;
    newEntryRef.current = "";
    dispatch({ type: "inlineCreateEnded" });
  }

  const deletion = useMutation({
    mutationFn: async (p: NonNullable<PendingDelete>) => {
      if (p.kind === "skill") await api.deleteSkill(p.skill);
      else await api.deleteSkillPath(p.skill, p.path);
    },
    onSuccess: (_, p) => {
      if (p.kind === "skill") {
        toast.success(t("Skill deleted: {name}", { name: p.skill }));
        // Deselects only when the deleted skill is the one open.
        dispatch({ type: "skillDeleted", skill: p.skill });
      } else {
        toast.success(t("Deleted: {path}", { path: p.path }));
        // Deselects only when the deleted file is the one open.
        dispatch({ type: "pathDeleted", skill: p.skill, path: p.path });
      }
      reload();
    },
    onError: (e) => toast.error(t("Delete failed: {error}", { error: e.message })),
    onSettled: () => dispatch({ type: "pendingDeleteChanged", pendingDelete: null }),
  });

  function runPendingDelete() {
    if (pendingDelete && skillsRead.seen) deletion.mutate(pendingDelete);
  }

  const fileSave = useMutation({
    mutationFn: (f: { skill: string; path: string; content: string }) => api.writeSkillFile(f.skill, f.path, f.content),
    onSuccess: (_, f) => {
      void writeQueryData(queryClient, queryKeys.readSkillFile(f.skill, f.path), f.content);
      toast.success(t("Saved"));
      dispatch({ type: "fileSaved" });
    },
    onError: (e) => toast.error(t("Save failed: {error}", { error: e.message })),
  });

  function saveFile() {
    if (!selected || selected.path === null || fileLoadedFor !== selected) return;
    fileSave.mutate({ skill: selected.skill, path: selected.path, content: fileContent });
  }

  async function toggleSkillMcp(skillName: string, mcpName: string, mcpOn: boolean) {
    if (!skillsFresh) return;
    const next = mcpOn ? [...detailMcps, mcpName] : detailMcps.filter((n) => n !== mcpName);
    dispatch({ type: "detailMcpsSet", mcps: next });
    try {
      await api.updateSkillMeta(skillName, { mcps: next });
      toast.success(mcpOn ? t('Linked "{name}"', { name: mcpName }) : t('Unlinked "{name}"', { name: mcpName }));
      reload();
    } catch (e) {
      // roll back on error
      dispatch({ type: "detailMcpsSet", mcps: detailMcps });
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    }
  }

  async function toggleVisibility(skillName: string, agentId: string, agentName: string) {
    const on = (visibility[skillName] ?? []).includes(agentId);
    if (!canToggleVisibility(skillName, on)) return;
    try {
      await api.toggleSkillVisibility(agentId, skillName, !on);
      toast.success(
        on
          ? t('Revoked visibility to "{name}"', { name: agentName })
          : t('Granted visibility to "{name}"', { name: agentName }),
      );
      void refreshQueries(queryClient, { queryKey: queryKeys.skillVisibility(skillName), exact: true });
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    }
  }

  const skillCreate = useMutation({
    mutationFn: async ({
      skill,
      visibility,
    }: {
      skill: Parameters<typeof api.createSkill>[0];
      visibility: string[];
    }) => {
      await api.createSkill(skill);
      // apply initial visibility (fire-and-forget per agent; best-effort)
      await Promise.all(visibility.map((id) => api.toggleSkillVisibility(id, skill.name, true)));
    },
    onSuccess: () => {
      toast.success(t("Skill created"));
      dispatch({ type: "newSkillCreated" });
      reload();
    },
    onError: (e) => toast.error(t("Create failed: {error}", { error: e.message })),
  });

  function createNewSkill() {
    if (!newName.trim()) {
      toast.error(t("Please fill in the name"));
      return;
    }
    if (!newDesc.trim()) {
      toast.error(t("description is required"));
      return;
    }
    skillCreate.mutate({
      skill: {
        name: newName.trim(),
        description: newDesc.trim(),
        license: newLicense.trim() || undefined,
        compatibility: newCompat.trim() || undefined,
        mcps: newMcps.length ? newMcps : undefined,
        instructions: newInst.trim() || undefined,
      },
      visibility: newVisibility,
    });
  }

  // ── Inline input JSX helper (NOT a React component — avoids remount on re-render) ──
  // Defined as a plain function returning JSX so React never sees a new component type.
  function inlineInputJSX(indent: number) {
    return (
      <div
        key="__inline_create__"
        className="flex items-center gap-1 py-0.5 pe-2"
        style={{ paddingInlineStart: indent }}
      >
        {creating?.kind === "dir" ? (
          <FolderIcon className="size-3.5 shrink-0 text-amber-500" />
        ) : (
          <FileTextIcon className="size-3.5 shrink-0 text-muted-foreground" />
        )}
        <Input
          ref={inlineRef}
          className="h-6 flex-1 px-1 py-0 font-mono text-xs"
          aria-label={creating?.kind === "dir" ? t("Folder name") : t("New file")}
          placeholder={creating?.kind === "dir" ? "folder-name" : "filename.py"}
          value={newEntryName}
          onChange={(e) => dispatch({ type: "inlineCreateNameChanged", name: e.target.value })}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              cancelRef.current = false;
              void commitCreate();
            }
            if (e.key === "Escape") cancelCreate();
          }}
          onBlur={() => {
            void commitCreate();
          }}
        />
      </div>
    );
  }

  // ── Recursive tree renderer ───────────────────────────────────────────────
  function renderTree(nodes: TreeNode[], skill: string, depth: number): React.ReactNode {
    // depth+1: the skill root sits at 8px (px-2); its children indent one step
    // further in so the tree reads as nested under the skill folder.
    const baseIndent = 8 + (depth + 1) * 14;
    return nodes.map((node) => {
      if (node.type === "dir") {
        const key = `${skill}:${node.path}`;
        const open = expanded.has(key);
        return (
          <div key={node.path}>
            <div
              role="treeitem"
              aria-expanded={open}
              tabIndex={0}
              className="group relative flex cursor-pointer select-none items-center gap-1 rounded py-0.5 pe-1 text-sm hover:bg-muted"
              style={{ paddingInlineStart: baseIndent }}
              onClick={() => dispatch({ type: "nodeToggled", key })}
              onKeyDown={(e) => {
                if (e.target !== e.currentTarget || (e.key !== "Enter" && e.key !== " ")) return;
                e.preventDefault();
                dispatch({ type: "nodeToggled", key });
              }}
            >
              <ChevronRightIcon className={cn("size-3.5 shrink-0 transition-transform", open && "rotate-90")} />
              {open ? (
                <FolderOpenIcon className="size-3.5 shrink-0 text-amber-500" />
              ) : (
                <FolderIcon className="size-3.5 shrink-0 text-amber-500" />
              )}
              <span className="min-w-0 flex-1 truncate" title={node.path}>
                {node.name}
              </span>
              {/* Absolute so a long name can never push the actions out of view */}
              {admin && (
                <span className="absolute inset-y-0 end-1 hidden items-center gap-0.5 rounded bg-muted ps-1 group-hover:flex group-focus-within:flex">
                  <Button
                    size="icon"
                    variant="ghost"
                    className="size-5"
                    title={t("New file")}
                    aria-label={t("New file")}
                    onClick={(e) => {
                      e.stopPropagation();
                      startCreate(skill, node.path, "file");
                    }}
                  >
                    <FilePlusIcon className="size-3 text-muted-foreground" />
                  </Button>
                  <Button
                    size="icon"
                    variant="ghost"
                    className="size-5"
                    title={t("New folder")}
                    aria-label={t("New folder")}
                    onClick={(e) => {
                      e.stopPropagation();
                      startCreate(skill, node.path, "dir");
                    }}
                  >
                    <FolderPlusIcon className="size-3 text-muted-foreground" />
                  </Button>
                  <Button
                    size="icon"
                    variant="ghost"
                    className="size-5"
                    title={t("Delete folder")}
                    aria-label={t("Delete folder")}
                    onClick={(e) => {
                      e.stopPropagation();
                      dispatch({
                        type: "pendingDeleteChanged",
                        pendingDelete: { kind: "dir", skill, path: node.path },
                      });
                    }}
                  >
                    <Trash2Icon className="size-3 text-destructive" />
                  </Button>
                </span>
              )}
            </div>
            {open && (
              <>
                {renderTree(node.children, skill, depth + 1)}
                {creating?.skill === skill && creating.inDir === node.path && inlineInputJSX(baseIndent + 14)}
              </>
            )}
          </div>
        );
      }

      // file node
      const isSelected = selected?.skill === skill && selected.path === node.path;
      return (
        <div
          key={node.path}
          role="treeitem"
          aria-selected={isSelected}
          tabIndex={0}
          className={cn(
            "group relative flex cursor-pointer select-none items-center gap-1 rounded py-0.5 pe-1 text-sm",
            isSelected ? "bg-accent text-accent-foreground" : "hover:bg-muted",
          )}
          style={{ paddingInlineStart: baseIndent + 16 }}
          onClick={() => dispatch({ type: "selected", selected: { skill, path: node.path } })}
          onKeyDown={(e) => {
            if (e.target !== e.currentTarget || (e.key !== "Enter" && e.key !== " ")) return;
            e.preventDefault();
            dispatch({ type: "selected", selected: { skill, path: node.path } });
          }}
        >
          <FileTextIcon className="size-3.5 shrink-0 text-muted-foreground" />
          <span className="min-w-0 flex-1 truncate font-mono text-xs" title={node.path}>
            {node.name}
          </span>
          {admin && (
            <span
              className={cn(
                "absolute inset-y-0 end-1 hidden items-center rounded ps-1 group-hover:flex group-focus-within:flex",
                isSelected ? "bg-accent" : "bg-muted",
              )}
            >
              <Button
                size="icon"
                variant="ghost"
                className="size-5"
                title={t("Delete file")}
                aria-label={t("Delete file")}
                onClick={(e) => {
                  e.stopPropagation();
                  dispatch({ type: "pendingDeleteChanged", pendingDelete: { kind: "file", skill, path: node.path } });
                }}
              >
                <Trash2Icon className="size-3 text-destructive" />
              </Button>
            </span>
          )}
        </div>
      );
    });
  }

  const selectedSkill = selected ? (skills.find((s) => s.name === selected.skill) ?? null) : null;

  return (
    <div data-content-padding="false" className="flex flex-1 flex-col overflow-hidden">
      <div className="flex items-center gap-3 border-b px-4 py-2.5 lg:px-6">
        <div className="flex flex-col gap-0.5">
          <h1 className="text-sm font-semibold leading-tight">{t("Skill")}</h1>
          <p className="text-muted-foreground text-xs">
            {t("Skill library · agentskills.io spec · visibility granted per agent")}
          </p>
        </div>
        {/* Gap list: skills agents invoke by name but missing from the library — direct evidence of what to add. */}
        {missing.length > 0 && (
          <Popover>
            <PopoverTrigger asChild>
              <Button size="sm" variant="outline" className="ms-auto">
                <AlertTriangleIcon className="size-3.5 text-amber-500" />
                {t("{count} missed calls", { count: missing.length })}
              </Button>
            </PopoverTrigger>
            <PopoverContent align="end" className="w-80">
              <p className="mb-2 text-xs text-muted-foreground">
                {t("Skills agents invoke by name that do not exist in the library. Sorted by invocation count.")}
              </p>
              <div className="space-y-1">
                {missing.map((m) => (
                  <div key={m.skill} className="flex items-center gap-2 text-sm">
                    <code className="min-w-0 flex-1 truncate font-mono text-xs" title={m.skill}>
                      {m.skill}
                    </code>
                    <span className="shrink-0 text-xs tabular-nums text-muted-foreground">
                      {t("{count} calls", { count: m.calls })}
                    </span>
                    <span className="shrink-0 text-xs text-muted-foreground">
                      {formatShortDateTime(m.last_used, { seconds: false, empty: t("Never called") })}
                    </span>
                  </div>
                ))}
              </div>
            </PopoverContent>
          </Popover>
        )}
      </div>
      <div className="flex flex-1 flex-col overflow-hidden md:flex-row">
        {/* ── left file tree ── */}
        <div className="flex h-72 w-full shrink-0 flex-col border-b md:h-auto md:w-64 md:border-e md:border-b-0">
          {admin && (
            <div className="flex flex-col gap-2 border-b p-2">
              <Button
                size="sm"
                variant="outline"
                className="w-full"
                onClick={() => dispatch({ type: "newSkillOpenChanged", open: true })}
              >
                <PlusIcon className="size-3.5" />
                {t("Create skill")}
              </Button>
              <input
                ref={uploadRef}
                type="file"
                accept=".zip,application/zip"
                className="hidden"
                onChange={onUploadPick}
              />
              <Button
                size="sm"
                variant="outline"
                className="w-full"
                disabled={upload.isPending}
                onClick={() => uploadRef.current?.click()}
                title={t("Upload a .zip archive containing SKILL.md")}
              >
                <UploadIcon className="size-3.5" />
                {upload.isPending ? t("Uploading…") : t("Upload archive")}
              </Button>
            </div>
          )}
          {/* Radix viewport wraps children in a display:table div that grows with
              content — force it to block so long names truncate instead of
              widening the rows past the sidebar. */}
          <ScrollArea className="min-h-0 flex-1 [&>[data-slot=scroll-area-viewport]>div]:!block">
            <div className="p-1">
              {skills.map((s) => {
                const isOpen = expanded.has(s.name);
                const tree = buildTree(s.files);
                const isSkillSelected = selected?.skill === s.name && selected.path === null;
                return (
                  <div key={s.name}>
                    {/* skill root node */}
                    <div
                      role="treeitem"
                      aria-expanded={isOpen}
                      aria-selected={isSkillSelected}
                      tabIndex={0}
                      className={cn(
                        "group relative flex cursor-pointer select-none items-center gap-1 rounded px-2 py-1 text-sm",
                        isSkillSelected ? "bg-accent text-accent-foreground" : "hover:bg-muted",
                      )}
                      onClick={() => {
                        dispatch({ type: "nodeToggled", key: s.name });
                        dispatch({ type: "selected", selected: { skill: s.name, path: null } });
                      }}
                      onKeyDown={(e) => {
                        if (e.target !== e.currentTarget || (e.key !== "Enter" && e.key !== " ")) return;
                        e.preventDefault();
                        dispatch({ type: "nodeToggled", key: s.name });
                        dispatch({ type: "selected", selected: { skill: s.name, path: null } });
                      }}
                    >
                      <ChevronRightIcon
                        className={cn("size-3.5 shrink-0 transition-transform", isOpen && "rotate-90")}
                      />
                      {isOpen ? (
                        <FolderOpenIcon className="size-3.5 shrink-0 text-blue-500" />
                      ) : (
                        <FolderIcon className="size-3.5 shrink-0 text-blue-500" />
                      )}
                      <span className="min-w-0 flex-1">
                        <span className="block truncate font-semibold" title={s.name}>
                          {s.name}
                        </span>
                        {s.not_offered && (
                          <span className="block text-[11px] text-muted-foreground leading-tight">
                            {t("Not offered: {reason}", { reason: t(s.not_offered) })}
                          </span>
                        )}
                      </span>
                      {s.calls > 0 && (
                        <span
                          className="shrink-0 rounded bg-muted px-1 text-[10px] tabular-nums text-muted-foreground"
                          title={t("Called {count} times · last {time}", {
                            count: s.calls,
                            time: formatShortDateTime(s.last_used, { seconds: false, empty: t("Never called") }),
                          })}
                        >
                          {s.calls}
                        </span>
                      )}
                      {admin && (
                        <span
                          className={cn(
                            "absolute inset-y-0 end-1 hidden items-center gap-0.5 rounded ps-1 group-hover:flex group-focus-within:flex",
                            isSkillSelected ? "bg-accent" : "bg-muted",
                          )}
                        >
                          <Button
                            size="icon"
                            variant="ghost"
                            className="size-5"
                            title={t("New file")}
                            aria-label={t("New file")}
                            onClick={(e) => {
                              e.stopPropagation();
                              startCreate(s.name, "", "file");
                            }}
                          >
                            <FilePlusIcon className="size-3 text-muted-foreground" />
                          </Button>
                          <Button
                            size="icon"
                            variant="ghost"
                            className="size-5"
                            title={t("New folder")}
                            aria-label={t("New folder")}
                            onClick={(e) => {
                              e.stopPropagation();
                              startCreate(s.name, "", "dir");
                            }}
                          >
                            <FolderPlusIcon className="size-3 text-muted-foreground" />
                          </Button>
                          <Button
                            size="icon"
                            variant="ghost"
                            className="size-5"
                            title={t("Delete skill")}
                            aria-label={t("Delete skill")}
                            onClick={(e) => {
                              e.stopPropagation();
                              dispatch({
                                type: "pendingDeleteChanged",
                                pendingDelete: { kind: "skill", skill: s.name },
                              });
                            }}
                          >
                            <Trash2Icon className="size-3 text-destructive" />
                          </Button>
                        </span>
                      )}
                    </div>

                    {/* expanded: recursive file tree */}
                    {isOpen && (
                      <>
                        {renderTree(tree, s.name, 0)}
                        {creating?.skill === s.name && creating.inDir === "" && inlineInputJSX(22)}
                      </>
                    )}
                  </div>
                );
              })}

              {!skillsQuery.data ? (
                <div className="p-3">{readPending(skillsQuery)}</div>
              ) : (
                skills.length === 0 && (
                  <p className="p-3 text-xs text-muted-foreground">
                    {admin ? t('No skills yet — click "Create" to get started') : t("(no Skills)")}
                  </p>
                )
              )}
            </div>
          </ScrollArea>
        </div>

        {/* ── right panel ── */}
        <div className="flex flex-1 flex-col overflow-auto p-4">
          {!selected && !skillsQuery.data && readPending(skillsQuery)}
          {!selected && skillsQuery.data && (
            <SkillsOverview
              skills={skills}
              missing={missing}
              onSelect={(name) => dispatch({ type: "selected", selected: { skill: name, path: null } })}
            />
          )}

          {selected && selected.path === null && selectedSkill && (
            <div className="max-w-5xl space-y-5">
              <div>
                <h2 className="font-mono text-base font-semibold">{selectedSkill.name}</h2>
                {selectedSkill.description && (
                  <p className="mt-1 text-sm text-muted-foreground">{selectedSkill.description}</p>
                )}
                <div className="mt-2 flex flex-wrap gap-2">
                  {selectedSkill.license && (
                    <Badge variant="outline" className="text-xs font-normal">
                      {t("License: {license}", { license: selectedSkill.license })}
                    </Badge>
                  )}
                  {selectedSkill.compatibility && (
                    <Badge variant="secondary" className="text-xs font-normal">
                      {selectedSkill.compatibility}
                    </Badge>
                  )}
                </div>
              </div>

              {/* Two columns: config (MCP/visibility) primary on the left, call stats secondary on the right.
                  Below lg they fall back to one column via flex-row-reverse — stats come first in DOM order,
                  so on narrow screens they land above the config (same top-down order as before the redesign). */}
              <div className="flex flex-col gap-6 lg:flex-row-reverse lg:items-start">
                {/* ── right: call stats ── */}
                <div className="space-y-2 lg:w-80 lg:shrink-0">
                  <Label className="text-xs text-muted-foreground">{t("Call stats")}</Label>
                  <div className="grid grid-cols-3 gap-2">
                    <div className="rounded-md border p-2">
                      <p className="text-lg font-semibold tabular-nums">{selectedSkill.calls}</p>
                      <p className="text-xs text-muted-foreground">{t("Total calls")}</p>
                    </div>
                    <div className="rounded-md border p-2">
                      <p className="text-lg font-semibold tabular-nums">{selectedSkill.tasks}</p>
                      <p className="text-xs text-muted-foreground">{t("AutoAi runs covered")}</p>
                    </div>
                    <div className="rounded-md border p-2">
                      <p
                        className="truncate text-sm font-medium"
                        title={formatShortDateTime(selectedSkill.last_used, {
                          seconds: false,
                          empty: t("Never called"),
                        })}
                      >
                        {formatShortDateTime(selectedSkill.last_used, { seconds: false, empty: t("Never called") })}
                      </p>
                      <p className="text-xs text-muted-foreground">{t("Last called")}</p>
                    </div>
                  </div>
                  {selectedSkill.usage_agents.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1">
                      <span className="text-xs text-muted-foreground">{t("Called by:")}</span>
                      {selectedSkill.usage_agents.map((k) => (
                        <Badge key={k} variant="secondary" className="text-xs font-normal">
                          {k}
                        </Badge>
                      ))}
                    </div>
                  )}
                  {usageLoading ? (
                    <p className="text-xs text-muted-foreground">{t("Loading call details…")}</p>
                  ) : usageCalls.length > 0 ? (
                    <div className="rounded-md border">
                      <div className="border-b px-2 py-1 text-xs text-muted-foreground">
                        {t("Last {count} calls", { count: usageCalls.length })}
                      </div>
                      <div className="max-h-56 overflow-y-auto">
                        {usageCalls.map((c, i) => (
                          <div
                            key={`${c.ts}-${i}`}
                            className="flex items-center gap-2 border-b px-2 py-1 text-xs last:border-b-0"
                          >
                            <span className="tabular-nums text-muted-foreground">
                              {formatShortDateTime(c.ts, { seconds: false, empty: t("Never called") })}
                            </span>
                            <Badge variant="outline" className="font-normal">
                              {c.agent_key || "—"}
                            </Badge>
                            <span className="ms-auto text-muted-foreground">
                              {c.task_id > 0
                                ? t("AutoAi run #{id}", { id: c.task_id })
                                : c.session_id
                                  ? t("Chat session")
                                  : "—"}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  ) : usageQuery.isError ? (
                    <ReadErrorNotice error={usageQuery.error} onRetry={() => void usageQuery.refetch()} />
                  ) : (
                    <p className="text-xs text-muted-foreground">{t("No call records yet.")}</p>
                  )}
                </div>

                {/* ── left: linked MCP + visibility ── */}
                <div className="space-y-5 lg:min-w-0 lg:flex-1">
                  {seesMcp && (
                    <div className="space-y-2">
                      <Label className="text-xs text-muted-foreground">
                        {t("Linked MCP")}
                        <span className="ms-1 font-normal">
                          {" "}
                          {t("(tools are disclosed/unlocked only when the skill loads)")}
                        </span>
                      </Label>
                      {!mcpQuery.data ? (
                        readPending(mcpQuery)
                      ) : mcpOptions.length === 0 ? (
                        <p className="text-xs text-muted-foreground">
                          {t('No MCP servers yet; add one on the "MCP" page.')}
                        </p>
                      ) : (
                        <div className="flex flex-wrap gap-x-4 gap-y-2">
                          {mcpOptions.map((m) => (
                            <div key={m.id} className="flex cursor-pointer items-center gap-2 text-sm">
                              <Checkbox
                                aria-label={m.name}
                                checked={detailMcps.includes(m.name)}
                                disabled={!skillsFresh}
                                onCheckedChange={(on) => toggleSkillMcp(selectedSkill.name, m.name, !!on)}
                              />
                              {m.name}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}

                  <div className="space-y-2">
                    <Label className="text-xs text-muted-foreground">{t("Visibility (granted per agent)")}</Label>
                    <div className="space-y-2">
                      {!agentsQuery.data && readPending(agentsQuery)}
                      {agents.map((a) => (
                        <div key={a.key} className="flex cursor-pointer items-center gap-2 text-sm">
                          <Checkbox
                            aria-label={a.name}
                            checked={(visibility[selectedSkill.name] ?? []).includes(a.id)}
                            disabled={
                              !admin ||
                              !canToggleVisibility(
                                selectedSkill.name,
                                (visibility[selectedSkill.name] ?? []).includes(a.id),
                              )
                            }
                            onCheckedChange={() => toggleVisibility(selectedSkill.name, a.id, a.name)}
                          />
                          {a.name}
                        </div>
                      ))}
                      {agentsQuery.data && agents.length === 0 && (
                        <span className="text-xs text-muted-foreground">{t("(no agents)")}</span>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {selected && selected.path !== null && (
            <div className="flex h-full flex-col gap-2">
              <div className="flex items-center gap-2 text-xs text-muted-foreground">
                <span className="font-medium text-foreground">{selected.skill}</span>
                <span>/</span>
                <span className="font-mono">{selected.path}</span>
                {admin && (
                  <Button
                    size="sm"
                    className="ms-auto"
                    onClick={saveFile}
                    disabled={!dirty || fileLoading || fileSave.isPending}
                  >
                    {fileSave.isPending ? t("Saving…") : t("Save")}
                  </Button>
                )}
              </div>
              {fileLoading ? (
                readPending(fileQuery)
              ) : (
                <Textarea
                  className="flex-1 resize-none font-mono text-xs"
                  readOnly={!admin}
                  aria-label={`${selected.skill}/${selected.path}`}
                  value={fileContent}
                  onChange={(e) => dispatch({ type: "fileEdited", content: e.target.value })}
                />
              )}
            </div>
          )}
        </div>
      </div>

      {/* ── delete confirmation ── */}
      <AlertDialog
        open={!!pendingDelete}
        onOpenChange={(o) => {
          if (!o) dispatch({ type: "pendingDeleteChanged", pendingDelete: null });
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {pendingDelete?.kind === "skill" && t('Delete skill "{name}"?', { name: pendingDelete.skill })}
              {pendingDelete?.kind === "dir" && t('Delete folder "{path}"?', { path: pendingDelete.path })}
              {pendingDelete?.kind === "file" && t('Delete file "{path}"?', { path: pendingDelete.path })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {pendingDelete?.kind === "skill"
                ? t(
                    "This deletes all of the skill's files, MCP links and visibility config. This action cannot be undone.",
                  )
                : pendingDelete?.kind === "dir"
                  ? t("This also deletes all files under the folder. This action cannot be undone.")
                  : t("This action cannot be undone.")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deletion.isPending}>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              disabled={deletion.isPending || !skillsRead.seen}
              onClick={(e) => {
                e.preventDefault();
                runPendingDelete();
              }}
            >
              {deletion.isPending ? t("Deleting…") : t("Delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* ── create skill dialog ── */}
      <Sheet open={newOpen} onOpenChange={(open) => dispatch({ type: "newSkillOpenChanged", open })}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 data-[side=right]:sm:max-w-xl">
          <SheetHeader className="px-4 pt-4">
            <SheetTitle>{t("Create skill")}</SheetTitle>
          </SheetHeader>
          <Tabs defaultValue="basic" className="flex min-h-0 flex-1 flex-col">
            <TabsList className="mx-4 mt-3 shrink-0 justify-start">
              <TabsTrigger value="basic">{t("Basics")}</TabsTrigger>
              {seesMcp && (
                <TabsTrigger value="mcp">
                  {t("Linked MCP")}
                  {newMcps.length > 0 && (
                    <span className="ms-1.5 rounded-full bg-primary px-1.5 py-0.5 text-[10px] leading-none text-primary-foreground">
                      {newMcps.length}
                    </span>
                  )}
                </TabsTrigger>
              )}
              <TabsTrigger value="visibility">
                {t("Visibility")}
                {newVisibility.length > 0 && (
                  <span className="ms-1.5 rounded-full bg-primary px-1.5 py-0.5 text-[10px] leading-none text-primary-foreground">
                    {newVisibility.length}
                  </span>
                )}
              </TabsTrigger>
            </TabsList>

            {/* basics */}
            <TabsContent
              value="basic"
              className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-4 pb-4 pt-4 data-[state=inactive]:hidden"
            >
              <div className="grid gap-1.5">
                <Label htmlFor="sk-name">
                  {t("Name")} <span className="text-destructive">*</span>
                </Label>
                <Input
                  id="sk-name"
                  placeholder="sqli-deepdive"
                  value={newName}
                  onChange={(e) => dispatch({ type: "newSkillFieldChanged", patch: { name: e.target.value } })}
                />
                <p className="text-muted-foreground text-xs">
                  {t("Lowercase letters / digits / hyphens, 1–64 characters")}
                </p>
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="sk-desc">
                  {t("Description")} <span className="text-destructive">*</span>
                </Label>
                <Textarea
                  id="sk-desc"
                  rows={2}
                  className="resize-none"
                  placeholder={t("What this skill does and when to use it.")}
                  value={newDesc}
                  onChange={(e) => dispatch({ type: "newSkillFieldChanged", patch: { desc: e.target.value } })}
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div className="grid gap-1.5">
                  <Label htmlFor="sk-license" className="text-muted-foreground text-xs">
                    license
                  </Label>
                  <Input
                    id="sk-license"
                    placeholder={t("MIT / Proprietary")}
                    value={newLicense}
                    onChange={(e) => dispatch({ type: "newSkillFieldChanged", patch: { license: e.target.value } })}
                  />
                </div>
                <div className="grid gap-1.5">
                  <Label htmlFor="sk-compatibility" className="text-muted-foreground text-xs">
                    compatibility
                  </Label>
                  <Input
                    id="sk-compatibility"
                    placeholder={t("Requires sqlmap, python3")}
                    value={newCompat}
                    onChange={(e) => dispatch({ type: "newSkillFieldChanged", patch: { compat: e.target.value } })}
                  />
                </div>
              </div>
              <div className="flex min-h-0 flex-1 flex-col gap-1.5">
                <Label htmlFor="sk-inst">
                  {t("Body")}{" "}
                  <span className="text-muted-foreground text-xs font-normal">
                    {t("(skeleton generated automatically when empty)")}
                  </span>
                </Label>
                <Textarea
                  id="sk-inst"
                  className="min-h-40 flex-1 resize-none font-mono text-sm leading-relaxed"
                  placeholder={t(
                    "## How to run\n\n1. Probe for errors first\n2. Distinguish blind injection types\n\nScripts go in the scripts/ directory.",
                  )}
                  value={newInst}
                  onChange={(e) => dispatch({ type: "newSkillFieldChanged", patch: { inst: e.target.value } })}
                />
              </div>
            </TabsContent>

            {/* linked MCP */}
            {seesMcp && (
              <TabsContent value="mcp" className="overflow-y-auto px-4 pb-4 pt-4 data-[state=inactive]:hidden">
                <p className="mb-3 text-xs text-muted-foreground">
                  {t("The selected MCP's tools are disclosed and unlocked only when the skill loads.")}
                </p>
                {!mcpQuery.data ? (
                  readPending(mcpQuery)
                ) : mcpOptions.length === 0 ? (
                  <p className="text-xs text-muted-foreground">{t('No MCP servers yet; add one on the "MCP" page.')}</p>
                ) : (
                  <div className="flex flex-col gap-2">
                    {mcpOptions.map((m) => (
                      <div key={m.id} className="flex cursor-pointer items-center gap-2 text-sm">
                        <Checkbox
                          aria-label={m.name}
                          checked={newMcps.includes(m.name)}
                          onCheckedChange={(on) => dispatch({ type: "newSkillMcpToggled", name: m.name, on: !!on })}
                        />
                        {m.name}
                      </div>
                    ))}
                  </div>
                )}
              </TabsContent>
            )}

            {/* visibility */}
            <TabsContent value="visibility" className="overflow-y-auto px-4 pb-4 pt-4 data-[state=inactive]:hidden">
              <p className="mb-3 text-xs text-muted-foreground">
                {t("The selected agents will see this skill once it is created.")}
              </p>
              {!agentsQuery.data ? (
                readPending(agentsQuery)
              ) : agents.length === 0 ? (
                <p className="text-xs text-muted-foreground">{t("(no agents)")}</p>
              ) : (
                <div className="flex flex-col gap-2">
                  {agents.map((a) => (
                    <div key={a.key} className="flex cursor-pointer items-center gap-2 text-sm">
                      <Checkbox
                        aria-label={a.name}
                        checked={newVisibility.includes(a.id)}
                        onCheckedChange={(on) => dispatch({ type: "newSkillAgentToggled", id: a.id, on: !!on })}
                      />
                      {a.name}
                    </div>
                  ))}
                </div>
              )}
            </TabsContent>
          </Tabs>

          <SheetFooter className="flex-row justify-end gap-2 border-t px-4 py-3">
            <Button variant="outline" onClick={() => dispatch({ type: "newSkillOpenChanged", open: false })}>
              {t("Cancel")}
            </Button>
            <Button onClick={createNewSkill} disabled={skillCreate.isPending}>
              {skillCreate.isPending ? t("Creating…") : t("Create")}
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>
    </div>
  );
}
