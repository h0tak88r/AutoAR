import { chatBridgePageReducer, initialChatBridgePageState } from "./chat-bridge-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const bridge = {
  kind: "telegram",
  enabled: true,
  config: { base_url: "https://api.example", bot_token: "__masked__" },
  allowed_chats: ["1", "-2"],
  allowed_users: ["3"],
  share_text: true,
  status: { state: "running" },
};
const reduce = (actions, state = initialChatBridgePageState) => actions.reduce(chatBridgePageReducer, state);

test("formReset fills the form from the bridge and never copies the stored token", () => {
  const s = reduce([{ type: "formReset", bridge }]);
  assert.equal(s.loaded, true);
  assert.deepEqual(s.form, {
    enabled: true,
    token: "",
    baseURL: "https://api.example",
    chats: "1\n-2",
    users: "3",
    shareText: true,
  });
});

test("formChanged edits one field and keeps the state when nothing changes", () => {
  const loaded = reduce([{ type: "formReset", bridge }]);
  const typed = reduce([{ type: "formChanged", patch: { chats: "1\n2" } }], loaded);
  assert.equal(typed.form.chats, "1\n2");
  assert.equal(typed.form.baseURL, "https://api.example");
  assert.equal(reduce([{ type: "formChanged", patch: { chats: "1\n2" } }], typed), typed);
});
