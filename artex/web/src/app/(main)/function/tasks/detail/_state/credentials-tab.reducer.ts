import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { setSlice } from "@/lib/reducers/slice";
import type { HuntTestAccount, TaskCredential } from "@/lib/types";

/** The "add credential" row. */
export type CredentialForm = {
  domain: string;
  username: string;
  /** Empty means the agent generates and records it. */
  password: string;
  note: string;
};

export type CredentialsTabState = {
  /** Null until the first load succeeds. */
  items: TaskCredential[] | null;
  /** Last load/add/delete error; only the busy flag of `requests.add` is used. */
  error: string;
  /** What AutoAR has for the hunt's program and the hunt does not have yet; for the admin. */
  saved: HuntTestAccount[];
  savedError: string;
  form: CredentialForm;
  requests: Requests<"add">;
};

export type CredentialsTabAction =
  | RequestAction<"add">
  | { type: "listLoaded"; items: TaskCredential[] }
  | { type: "failed"; error: string }
  | { type: "savedLoaded"; accounts: HuntTestAccount[] }
  | { type: "savedFailed"; error: string }
  | { type: "formFieldChanged"; patch: Partial<CredentialForm> }
  | { type: "credentialAdded" };

const emptyForm: CredentialForm = { domain: "", username: "", password: "", note: "" };

export const initialCredentialsTabState: CredentialsTabState = {
  items: null,
  error: "",
  saved: [],
  savedError: "",
  form: emptyForm,
  requests: createRequests(["add"]),
};

export function credentialsTabReducer(state: CredentialsTabState, action: CredentialsTabAction): CredentialsTabState {
  if (isRequestAction<"add">(action)) return setSlice(state, "requests", requestReducer(state.requests, action));
  switch (action.type) {
    case "listLoaded":
      // The tab polls every 15 s; an unchanged list returns the same state object, so React can bail out of the update.
      if (!state.error && JSON.stringify(state.items) === JSON.stringify(action.items)) return state;
      return { ...state, items: action.items, error: "" };
    case "failed":
      return { ...state, error: action.error };
    case "savedLoaded":
      if (!state.savedError && JSON.stringify(state.saved) === JSON.stringify(action.accounts)) return state;
      return { ...state, saved: action.accounts, savedError: "" };
    case "savedFailed":
      return { ...state, savedError: action.error };
    case "formFieldChanged":
      return { ...state, form: { ...state.form, ...action.patch } };
    case "credentialAdded":
      return { ...state, form: emptyForm };
  }
}
