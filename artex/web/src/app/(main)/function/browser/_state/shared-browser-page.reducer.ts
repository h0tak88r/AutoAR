import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { mergePatch, setSlice } from "@/lib/reducers/slice";
import type { SharedBrowserStatus } from "@/lib/types";

/** The address bar: what is typed, and whether the operator is typing (so tab changes don't overwrite it). */
export type AddressBar = {
  value: string;
  editing: boolean;
};

export type SharedBrowserPageState = {
  status: SharedBrowserStatus;
  frame: string;
  connected: boolean;
  address: AddressBar;
  /** `control` covers start/stop/navigation actions; load and input errors land on it too. */
  requests: Requests<"control">;
};

export type SharedBrowserPageAction =
  | RequestAction<"control">
  | { type: "statusChanged"; status: SharedBrowserStatus }
  | { type: "frameReceived"; frame: string }
  | { type: "connectionChanged"; connected: boolean }
  | { type: "addressChanged"; patch: Partial<AddressBar> };

/** The empty status comes from the page, which owns its defaults. */
export function initSharedBrowserPageState(status: SharedBrowserStatus): SharedBrowserPageState {
  return {
    status,
    frame: "",
    connected: false,
    address: { value: "", editing: false },
    requests: createRequests(["control"]),
  };
}

export function sharedBrowserPageReducer(
  state: SharedBrowserPageState,
  action: SharedBrowserPageAction,
): SharedBrowserPageState {
  if (isRequestAction<"control">(action)) return setSlice(state, "requests", requestReducer(state.requests, action));
  switch (action.type) {
    case "statusChanged":
      return { ...state, status: action.status };
    case "frameReceived":
      return { ...state, frame: action.frame };
    case "connectionChanged":
      return action.connected === state.connected ? state : { ...state, connected: action.connected };
    case "addressChanged":
      return setSlice(state, "address", mergePatch(state.address, action.patch));
  }
}
