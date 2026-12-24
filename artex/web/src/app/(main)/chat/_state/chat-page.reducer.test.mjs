import { CONVERSATION_LIST_PAGE, chatPageReducer, initChatPageState } from "./chat-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const conv = (id, agent_key = "auto", pinned = false) => ({ id, agent_key, pinned });
const reduce = (actions, state = initChatPageState()) => actions.reduce(chatPageReducer, state);
const loaded = (items) => [{ type: "list/loaded", items }, { type: "list/loadFinished" }];

test("a started conversation is inserted above the first unpinned row", () => {
  const s = reduce([
    ...loaded([conv(1, "auto", true), conv(2), conv(3)]),
    { type: "conversationStarted", conversation: conv(9), pending: { input: "hi" } },
  ]);
  assert.deepEqual(
    s.list.items.map((c) => c.id),
    [1, 9, 2, 3],
  );
  assert.deepEqual(s.draftByConv[9], { input: "hi" });
});

test("a started conversation keeps a draft typed in it before the hand-off", () => {
  const s = reduce([
    ...loaded([conv(9)]),
    { type: "draftChanged", id: 9, draft: { input: "newer", attachments: [] } },
    { type: "conversationStarted", conversation: conv(9), pending: { input: "rejected" } },
  ]);
  assert.deepEqual(s.draftByConv[9], { input: "newer", attachments: [] });
});

test("a draft follows the composer: kept while unsent, dropped once sent or cleared", () => {
  const file = [{ path: "a.txt" }];
  const started = reduce([
    ...loaded([conv(1)]),
    { type: "conversationStarted", conversation: conv(9), pending: { input: "hi", attachments: file } },
  ]);
  assert.equal(
    chatPageReducer(started, { type: "draftChanged", id: 9, draft: { input: "hi", attachments: file } }),
    started,
  );

  const typed = chatPageReducer(started, { type: "draftChanged", id: 1, draft: { input: "later", attachments: [] } });
  assert.deepEqual(typed.draftByConv[1], { input: "later", attachments: [] });
  assert.deepEqual(typed.draftByConv[9], { input: "hi", attachments: file });

  const textRemoved = chatPageReducer(typed, { type: "draftChanged", id: 9, draft: { input: "", attachments: file } });
  assert.deepEqual(textRemoved.draftByConv[9], { input: "", attachments: file });

  const sent = chatPageReducer(textRemoved, { type: "draftChanged", id: 9, draft: { input: "", attachments: [] } });
  assert.equal(9 in sent.draftByConv, false);
  assert.deepEqual(sent.draftByConv[1], { input: "later", attachments: [] });
  assert.equal(chatPageReducer(sent, { type: "draftChanged", id: 9, draft: { input: "", attachments: [] } }), sent);
});

test("a failed send keeps the rejected content unless the conversation is gone or has a newer draft", () => {
  const rejected = { input: "sent", attachments: [{ path: "a.txt" }] };
  const base = reduce(loaded([conv(1), conv(2)]));
  const restored = chatPageReducer(base, { type: "sendFailed", id: 1, draft: rejected });
  assert.equal(restored.draftByConv[1], rejected);
  assert.equal(chatPageReducer(restored, { type: "draftChanged", id: 1, draft: { ...rejected } }), restored);

  const newer = chatPageReducer(base, { type: "draftChanged", id: 2, draft: { input: "newer" } });
  assert.equal(chatPageReducer(newer, { type: "sendFailed", id: 2, draft: rejected }), newer);

  assert.equal(chatPageReducer(base, { type: "sendFailed", id: 7, draft: rejected }), base);
});

test("a finished upload joins the conversation's draft without duplicates", () => {
  const a = { path: "a.txt" };
  const b = { path: "b.txt" };
  const base = reduce([...loaded([conv(1), conv(2)]), { type: "draftChanged", id: 1, draft: { input: "typed" } }]);

  const first = chatPageReducer(base, { type: "attachmentsUploaded", id: 1, attachments: [a] });
  assert.deepEqual(first.draftByConv[1], { input: "typed", attachments: [a] });
  const second = chatPageReducer(first, { type: "attachmentsUploaded", id: 1, attachments: [a, b] });
  assert.deepEqual(second.draftByConv[1], { input: "typed", attachments: [a, b] });
  assert.equal(chatPageReducer(second, { type: "attachmentsUploaded", id: 1, attachments: [b] }), second);

  const fresh = chatPageReducer(base, { type: "attachmentsUploaded", id: 2, attachments: [a] });
  assert.deepEqual(fresh.draftByConv[2], { attachments: [a] });
  assert.equal(chatPageReducer(base, { type: "attachmentsUploaded", id: 7, attachments: [a] }), base);
});

test("deleting conversations drops their drafts", () => {
  const drafts = reduce([
    { type: "draftChanged", id: 1, draft: { input: "one" } },
    { type: "draftChanged", id: 2, draft: { input: "two" } },
    { type: "draftChanged", id: 3, draft: { input: "three" } },
  ]);
  const single = chatPageReducer(drafts, { type: "conversationDeleted", id: 1 });
  assert.deepEqual(Object.keys(single.draftByConv), ["2", "3"]);
  const bulk = chatPageReducer(single, { type: "bulkDeleteSettled", deleted: [2, 7], allSucceeded: true });
  assert.deepEqual(Object.keys(bulk.draftByConv), ["3"]);
});

test("a started conversation clears a filter that would hide it", () => {
  const s = reduce([
    { type: "agentFilterChanged", agentFilter: "web" },
    { type: "conversationStarted", conversation: conv(4, "auto") },
  ]);
  assert.equal(s.sidebar.agentFilter, null);
});

test("changing the agent filter resets paging, selection, dialog and rename", () => {
  const s = reduce([
    ...loaded([conv(1), conv(2)]),
    { type: "moreConversationsShown" },
    { type: "selection/set", ids: [1, 2] },
    { type: "bulkDeleteOpenChanged", open: true },
    { type: "renameChanged", patch: { id: 1, text: "old" } },
    { type: "agentFilterChanged", agentFilter: "auto" },
  ]);
  assert.equal(s.sidebar.visibleCount, CONVERSATION_LIST_PAGE);
  assert.equal(s.selection.size, 0);
  assert.equal(s.bulkDeleteOpen, false);
  assert.equal(s.rename.id, null);
  assert.equal(s.rename.text, "old");
});

test("deleting a conversation unchecks it; deleting an unchecked one keeps the state", () => {
  const s = reduce([
    { type: "selection/set", ids: [1, 2] },
    { type: "conversationDeleted", id: 2 },
  ]);
  assert.deepEqual([...s.selection], [1]);
  assert.equal(chatPageReducer(s, { type: "conversationDeleted", id: 7 }), s);
});

test("bulk delete keeps selection mode only when some deletes failed", () => {
  const base = reduce([
    { type: "selectionModeEntered" },
    { type: "selection/set", ids: [1, 2, 3] },
    { type: "bulkDeleteOpenChanged", open: true },
  ]);
  const partial = chatPageReducer(base, { type: "bulkDeleteSettled", deleted: [1, 2], allSucceeded: false });
  assert.deepEqual([...partial.selection], [3]);
  assert.equal(partial.selectionMode, true);
  assert.equal(partial.bulkDeleteOpen, false);
  const full = chatPageReducer(base, { type: "bulkDeleteSettled", deleted: [1, 2, 3], allSucceeded: true });
  assert.equal(full.selectionMode, false);
  assert.equal(full.selection.size, 0);
});

test("an unchanged list poll keeps the same state; a changed row is updated", () => {
  const s = reduce(loaded([conv(1), conv(2)]));
  assert.equal(reduce(loaded([conv(1), conv(2)]), s), s);
  const renamed = reduce(loaded([conv(1), { ...conv(2), title: "renamed" }]), s);
  assert.equal(renamed.list.items[1].title, "renamed");
  assert.equal(renamed.list.items[0].id, 1);
});

test("an empty first load still marks the list loaded", () => {
  assert.equal(reduce(loaded([])).list.loaded, true);
});
