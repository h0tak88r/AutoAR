"use client";

import * as React from "react";

import { PlusIcon, TrashIcon } from "lucide-react";
import { toast } from "sonner";

import { confirmDelete } from "@/components/autoar-confirm-delete";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";

import { LinkedBrowsers } from "../_components/linked-browsers";
import { SavedAccounts } from "../_components/saved-accounts";
import { credentialsTabReducer, initialCredentialsTabState } from "../_state/credentials-tab.reducer";

// Credentials tab (#3): the task's test accounts — user-declared (program alias
// accounts) and agent-recorded (accounts the workers registered themselves).
// Passwords are masked server-side and never sent to the browser.
// offerSaved lets the admin add accounts that are saved in AutoAR. Below them are the
// browsers that keep the hunt signed in; over means that no more of them can be linked.
export function CredentialsTab({ taskId, offerSaved, over }: { taskId: string; offerSaved: boolean; over: boolean }) {
  const [state, dispatch] = React.useReducer(credentialsTabReducer, initialCredentialsTabState);
  const { items, error, form } = state;
  const adding = state.requests.add.pending;
  const { domain, username, password, note } = form;

  const load = React.useCallback(() => {
    api
      .taskCredentials(taskId)
      .then((r) => dispatch({ type: "listLoaded", items: r }))
      .catch((e) => dispatch({ type: "failed", error: (e as Error).message }));
    if (!offerSaved) return;
    api
      .savedTaskAccounts(taskId)
      .then((accounts) => dispatch({ type: "savedLoaded", accounts }))
      .catch((e) => dispatch({ type: "savedFailed", error: (e as Error).message }));
  }, [taskId, offerSaved]);

  React.useEffect(() => {
    load();
    // Agent runs can record credentials mid-task; a light poll keeps the tab current.
    return setVisibleInterval(load, 15000);
  }, [load]);

  async function add() {
    if (!domain.trim() || !username.trim()) return;
    dispatch({ type: "request/started", key: "add" });
    try {
      await api.addTaskCredential(taskId, {
        domain: domain.trim(),
        username: username.trim(),
        password, // empty = "agent generates and records it"
        note: note.trim(),
      });
      dispatch({ type: "credentialAdded" });
      load();
    } catch (e) {
      dispatch({ type: "failed", error: (e as Error).message });
    } finally {
      dispatch({ type: "request/finished", key: "add" });
    }
  }

  async function addSaved(id: number) {
    dispatch({ type: "request/started", key: "add" });
    try {
      await api.addSavedTaskAccount(taskId, id);
      load();
    } catch (e) {
      toast.error((e as Error).message); // the next poll clears the error line
    } finally {
      dispatch({ type: "request/finished", key: "add" });
    }
  }

  async function remove(id: number) {
    if (!(await confirmDelete(items?.find((c) => c.id === id)?.username ?? ""))) return;
    try {
      await api.deleteTaskCredential(taskId, id);
      load();
    } catch (e) {
      dispatch({ type: "failed", error: (e as Error).message });
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader>
          <CardTitle>{t("Test accounts")}</CardTitle>
          <CardDescription>
            {t(
              "Test accounts for this AutoAi run. Entries with an empty password mean the agent registers that account and records it. Agent-recorded accounts appear here automatically.",
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {error ? <p className="text-destructive text-sm">{error}</p> : null}
          {items === null ? (
            <Skeleton className="h-24 w-full" />
          ) : items.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>{t("No test accounts")}</EmptyTitle>
                <EmptyDescription>
                  {t(
                    "Add one below, or declare them when creating the AutoAi run — the agent reuses them for authenticated testing.",
                  )}
                </EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <div className="flex flex-col divide-y">
              {items.map((c) => (
                <div key={c.id} className="flex flex-wrap items-center gap-2 py-2.5">
                  <code className="text-sm font-medium">{c.domain}</code>
                  <span className="text-muted-foreground text-sm">{c.username}</span>
                  <Badge variant={c.source === "agent" ? "secondary" : "outline"}>
                    {c.source === "agent" ? t("agent-recorded") : t("declared")}
                  </Badge>
                  <div className="ms-auto flex items-center gap-1">
                    <code className="max-w-40 truncate rounded bg-muted px-2 py-0.5 text-sm">
                      {c.password === "" && !c.secrets?.length ? t("— agent generates —") : t("stored, hidden")}
                    </code>
                    <Button
                      size="icon"
                      variant="ghost"
                      className="size-7"
                      aria-label={t("Delete credential")}
                      onClick={() => remove(c.id)}
                    >
                      <TrashIcon />
                    </Button>
                  </div>
                  {c.note ? <p className="text-muted-foreground w-full text-xs">{c.note}</p> : null}
                </div>
              ))}
            </div>
          )}
          {offerSaved && (
            <SavedAccounts accounts={state.saved} error={state.savedError} disabled={adding} onAdd={addSaved} />
          )}
          <div className="grid gap-2 sm:grid-cols-[1fr_1fr_1fr_auto]">
            <Input
              placeholder={t("domain (e.g. target.example.com)")}
              value={domain}
              onChange={(e) => dispatch({ type: "formFieldChanged", patch: { domain: e.target.value } })}
            />
            <Input
              placeholder={t("email or username")}
              value={username}
              onChange={(e) => dispatch({ type: "formFieldChanged", patch: { username: e.target.value } })}
            />
            <Input
              placeholder={t("password (empty = agent generates)")}
              type="password"
              autoComplete="new-password"
              value={password}
              onChange={(e) => dispatch({ type: "formFieldChanged", patch: { password: e.target.value } })}
            />
            <Button variant="outline" disabled={adding || !domain.trim() || !username.trim()} onClick={add}>
              <PlusIcon /> {t("Add")}
            </Button>
            <Input
              className="sm:col-span-4"
              placeholder={t("note (optional, e.g. program alias account)")}
              value={note}
              onChange={(e) => dispatch({ type: "formFieldChanged", patch: { note: e.target.value } })}
            />
          </div>
          <p className="text-muted-foreground text-sm">
            {t(
              "The agents sign in with them, so they are sent to the AI models. Without a password the agent registers the account itself.",
            )}
          </p>
        </CardContent>
      </Card>
      <LinkedBrowsers taskId={taskId} over={over} />
    </div>
  );
}
