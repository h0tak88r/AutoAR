export type CreateAgentForm = {
  key: string;
  name: string;
  description: string;
};

export type CreateAgentDialogState = {
  open: boolean;
  form: CreateAgentForm;
};

export type CreateAgentDialogAction =
  | { type: "openChanged"; open: boolean }
  | { type: "formFieldChanged"; patch: Partial<CreateAgentForm> }
  | { type: "created" };

const EMPTY_FORM: CreateAgentForm = { key: "", name: "", description: "" };

export const initialCreateAgentDialogState: CreateAgentDialogState = {
  open: false,
  form: EMPTY_FORM,
};

export function createAgentDialogReducer(
  state: CreateAgentDialogState,
  action: CreateAgentDialogAction,
): CreateAgentDialogState {
  switch (action.type) {
    case "openChanged":
      return action.open === state.open ? state : { ...state, open: action.open };
    case "formFieldChanged":
      return { ...state, form: { ...state.form, ...action.patch } };
    case "created":
      return { ...state, open: false, form: EMPTY_FORM };
  }
}
