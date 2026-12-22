"use client";

import * as React from "react";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDownIcon, ArrowUpIcon, PlusIcon } from "lucide-react";
import { toast } from "sonner";

import {
  findingTrafficPanelReducer,
  initialFindingTrafficPanelState,
} from "@/components/_state/finding-traffic-panel.reducer";
import { TrafficEvidenceViewer } from "@/components/traffic-evidence-viewer";
import { TrafficPickerDialog } from "@/components/traffic-picker-dialog";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Textarea } from "@/components/ui/textarea";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { refreshQueries, writeQueryData } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import type { FindingTraffic, TrafficEvidenceRole } from "@/lib/types";

const ROLES: Record<TrafficEvidenceRole, string> = {
  baseline: t("Baseline"),
  proof: t("Vulnerability proof"),
  verification: t("Supplementary verification"),
  supporting: t("Supporting evidence"),
};

export function FindingTrafficPanel({
  findingId,
  contextTask,
  readOnly,
  onChanged,
}: {
  findingId: string;
  contextTask?: string;
  readOnly?: boolean;
  onChanged: () => void;
}) {
  const [state, dispatch] = React.useReducer(findingTrafficPanelReducer, initialFindingTrafficPanelState);
  const { binding: editing, role, note, version: editVersion } = state.editor;
  const { adding, preview } = state;
  const queryClient = useQueryClient();
  const trafficKey = queryKeys.findingTraffic(findingId, contextTask);
  const trafficQuery = useQuery({ queryKey: trafficKey, queryFn: () => api.findingTraffic(findingId, contextTask) });
  const data = trafficQuery.data ?? null;
  const error = trafficQuery.isError ? trafficQuery.error.message : "";
  const reload = () => void refreshQueries(queryClient, { queryKey: trafficKey });

  const change = useMutation({
    mutationFn: (action: () => Promise<FindingTraffic>) => action(),
    onSuccess: (next) => {
      void writeQueryData(queryClient, trafficKey, next);
      dispatch({ type: "editorChanged", patch: { binding: null } });
      onChanged();
      toast.success(t("Traffic evidence updated"));
    },
    onError: (e) => {
      toast.error(e.message);
      reload();
    },
  });
  const busy = change.isPending;

  function move(index: number, delta: number) {
    if (!data) return;
    const ids = data.bindings.map((b) => b.id);
    [ids[index], ids[index + delta]] = [ids[index + delta], ids[index]];
    change.mutate(() => api.orderFindingTraffic(findingId, ids, data.version, contextTask));
  }

  return (
    <>
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle>
              {t("Linked traffic")} {data ? `(${data.bindings.length})` : ""}
            </CardTitle>
            {!readOnly ? (
              <Button
                variant="outline"
                size="sm"
                disabled={!data || busy}
                onClick={() => dispatch({ type: "addingChanged", open: true })}
              >
                <PlusIcon data-icon="inline-start" />
                {t("Link traffic")}
              </Button>
            ) : (
              <Badge variant="outline">{t("Inherited evidence · read-only")}</Badge>
            )}
          </div>
          <CardDescription>
            {t(
              "Requests and responses organized in reproduction order. Bound evidence is kept even after raw traffic is purged.",
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {error ? (
            <Alert variant="destructive">
              <AlertDescription>
                {error}
                <Button variant="link" onClick={reload}>
                  {t("Retry")}
                </Button>
              </AlertDescription>
            </Alert>
          ) : null}
          {error && !data?.bindings.length ? null : !data ? (
            <Skeleton className="h-28 w-full" />
          ) : data.bindings.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>{t("No linked traffic")}</EmptyTitle>
                <EmptyDescription>
                  {t("Link baseline, vulnerability proof, and supplementary verification requests.")}
                </EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            data.bindings.map((b, index) => (
              <div key={b.id} className="flex min-w-0 flex-col gap-2 rounded-md border p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant="outline">
                    {index + 1}. {ROLES[b.role]}
                  </Badge>
                  <Badge variant="secondary">
                    {b.snapshot.method} · {b.snapshot.status}
                  </Badge>
                  <span className="text-xs text-muted-foreground">{t("Evidence #{id}", { id: b.id })}</span>
                </div>
                <Button
                  variant="link"
                  className="h-auto justify-start p-0 text-start whitespace-normal"
                  onClick={() => dispatch({ type: "previewChanged", id: b.id })}
                >
                  <span className="break-all font-mono text-xs">{b.snapshot.url}</span>
                </Button>
                {b.note ? <p className="text-sm whitespace-pre-wrap">{b.note}</p> : null}
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs text-muted-foreground">
                    {new Date(b.snapshot.captured_at * 1000).toLocaleString(intlLocale)}
                  </span>
                  <div className="flex flex-wrap gap-1">
                    <Button variant="outline" size="sm" onClick={() => dispatch({ type: "previewChanged", id: b.id })}>
                      {t("View message")}
                    </Button>
                    {!readOnly ? (
                      <>
                        <Button
                          variant="ghost"
                          size="sm"
                          disabled={busy}
                          onClick={() => dispatch({ type: "editStarted", binding: b, version: data.version })}
                        >
                          {t("Edit note")}
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon-sm"
                          aria-label={t("Move evidence {id} up", { id: b.id })}
                          disabled={busy || index === 0}
                          onClick={() => move(index, -1)}
                        >
                          <ArrowUpIcon />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon-sm"
                          aria-label={t("Move evidence {id} down", { id: b.id })}
                          disabled={busy || index === data.bindings.length - 1}
                          onClick={() => move(index, 1)}
                        >
                          <ArrowDownIcon />
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          disabled={busy}
                          onClick={() =>
                            change.mutate(() => api.removeFindingTraffic(findingId, b.id, data.version, contextTask))
                          }
                        >
                          {t("Unlink")}
                        </Button>
                      </>
                    ) : null}
                  </div>
                </div>
              </div>
            ))
          )}
        </CardContent>
      </Card>
      {adding && data ? (
        <TrafficPickerDialog
          findingId={findingId}
          contextTask={contextTask}
          bound={data.bindings}
          onClose={() => dispatch({ type: "addingChanged", open: false })}
          onBound={() => {
            reload();
            onChanged();
          }}
        />
      ) : null}
      <TrafficEvidenceViewer
        findingId={findingId}
        bindingId={preview}
        contextTask={contextTask}
        onClose={() => dispatch({ type: "previewChanged", id: null })}
      />
      <Dialog
        open={editing !== null}
        onOpenChange={(open) => {
          if (!open && !busy) dispatch({ type: "editorChanged", patch: { binding: null } });
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("Edit traffic evidence")}</DialogTitle>
            <DialogDescription>
              {t("Explain how this set of requests/responses supports the vulnerability conclusion.")}
            </DialogDescription>
          </DialogHeader>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="evidence-role">{t("Role")}</FieldLabel>
              <Select
                value={role}
                onValueChange={(v) => dispatch({ type: "editorChanged", patch: { role: v as TrafficEvidenceRole } })}
              >
                <SelectTrigger id="evidence-role">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {Object.entries(ROLES).map(([value, label]) => (
                      <SelectItem key={value} value={value}>
                        {label}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>
            <Field>
              <FieldLabel htmlFor="evidence-note">{t("Evidence note")}</FieldLabel>
              <Textarea
                id="evidence-note"
                value={note}
                onChange={(e) => dispatch({ type: "editorChanged", patch: { note: e.target.value } })}
              />
            </Field>
          </FieldGroup>
          <DialogFooter>
            <Button
              variant="outline"
              disabled={busy}
              onClick={() => dispatch({ type: "editorChanged", patch: { binding: null } })}
            >
              {t("Cancel")}
            </Button>
            <Button
              disabled={busy || !editing || !data}
              onClick={() => {
                if (editing && data)
                  change.mutate(() =>
                    api.editFindingTraffic(findingId, editing.id, editVersion, { role, note }, contextTask),
                  );
              }}
            >
              {t("Save note")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
