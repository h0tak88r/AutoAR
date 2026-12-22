import type { JudgeConfig } from "@/lib/types";

export const defaultJudge = (): JudgeConfig => ({
  enabled: false,
  mode: "closed",
  profile_id: 0,
  prompt: "",
  timeout_seconds: 15,
  fail_action: "ask",
  ask_timeout_seconds: 300,
  ask_timeout_action: "deny",
});

export type JudgeCardState = {
  cfg: JudgeConfig;
};

export type JudgeCardAction =
  | { type: "configLoaded"; cfg: JudgeConfig }
  | { type: "configChanged"; patch: Partial<JudgeConfig> };

export const initialJudgeCardState: JudgeCardState = {
  cfg: defaultJudge(),
};

export function judgeCardReducer(state: JudgeCardState, action: JudgeCardAction): JudgeCardState {
  switch (action.type) {
    case "configLoaded":
      return { ...state, cfg: action.cfg };
    case "configChanged":
      return { ...state, cfg: { ...state.cfg, ...action.patch } };
  }
}
