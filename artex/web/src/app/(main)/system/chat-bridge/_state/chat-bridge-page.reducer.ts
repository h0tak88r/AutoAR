import { mergePatch, setSlice } from "@/lib/reducers/slice";
import type { ChatBridge } from "@/lib/types";

export interface ChatBridgeForm {
  enabled: boolean;
  /** Empty = keep the stored token. */
  token: string;
  baseURL: string;
  /** One chat ID per line. */
  chats: string;
  /** One user ID per line, for groups. */
  users: string;
  shareText: boolean;
}

export function formFrom(b: ChatBridge | undefined): ChatBridgeForm {
  return {
    enabled: b?.enabled ?? false,
    token: "",
    baseURL: typeof b?.config.base_url === "string" ? b.config.base_url : "",
    chats: (b?.allowed_chats ?? []).join("\n"),
    users: (b?.allowed_users ?? []).join("\n"),
    shareText: b?.share_text ?? false,
  };
}

export type ChatBridgePageState = {
  form: ChatBridgeForm;
  loaded: boolean;
};

export type ChatBridgePageAction =
  | { type: "formReset"; bridge: ChatBridge | undefined }
  | { type: "formChanged"; patch: Partial<ChatBridgeForm> };

export const initialChatBridgePageState: ChatBridgePageState = {
  form: formFrom(undefined),
  loaded: false,
};

export function chatBridgePageReducer(state: ChatBridgePageState, action: ChatBridgePageAction): ChatBridgePageState {
  switch (action.type) {
    case "formReset":
      return { form: formFrom(action.bridge), loaded: true };
    case "formChanged":
      return setSlice(state, "form", mergePatch(state.form, action.patch));
  }
}
