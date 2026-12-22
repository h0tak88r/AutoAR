import { mergePatch, setSlice } from "@/lib/reducers/slice";

export type LoginForm = {
  password: string;
  agreed: boolean;
};

export type LoginTerms = {
  open: boolean;
  readToEnd: boolean;
};

export type LoginStatus = {
  checking: boolean;
  submitting: boolean;
  error: string;
};

export type LoginPageState = {
  form: LoginForm;
  terms: LoginTerms;
  status: LoginStatus;
};

export type LoginPageAction =
  | { type: "formChanged"; patch: Partial<LoginForm> }
  | { type: "termsChanged"; patch: Partial<LoginTerms> }
  | { type: "termsAgreed" }
  | { type: "statusCheckFailed"; error: string }
  | { type: "statusChecked" }
  | { type: "validationFailed"; error: string }
  | { type: "submitStarted" }
  | { type: "submitFailed"; error: string }
  | { type: "submitFinished" };

export const initialLoginPageState: LoginPageState = {
  form: { password: "", agreed: false },
  terms: { open: false, readToEnd: false },
  status: { checking: true, submitting: false, error: "" },
};

function withStatus(state: LoginPageState, patch: Partial<LoginStatus>): LoginPageState {
  return setSlice(state, "status", mergePatch(state.status, patch));
}

export function loginPageReducer(state: LoginPageState, action: LoginPageAction): LoginPageState {
  switch (action.type) {
    case "formChanged":
      return setSlice(state, "form", mergePatch(state.form, action.patch));
    case "termsChanged":
      return setSlice(state, "terms", mergePatch(state.terms, action.patch));
    case "termsAgreed":
      return { ...state, form: { ...state.form, agreed: true }, status: { ...state.status, error: "" } };
    case "statusCheckFailed":
    case "validationFailed":
    case "submitFailed":
      return withStatus(state, { error: action.error });
    case "statusChecked":
      return withStatus(state, { checking: false });
    case "submitStarted":
      return withStatus(state, { submitting: true, error: "" });
    case "submitFinished":
      return withStatus(state, { submitting: false });
  }
}
