import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import test from "node:test";

const { ProgramTaskFields } = await import("@/app/(main)/function/tasks/_components/program-task-fields");
const { initialProgramTaskState, programTaskReducer } = await import(
  "@/app/(main)/function/tasks/_state/program-task.reducer"
);

const program = { platform: "h1", handle: "acme", name: "Acme", in_scope: 1, paused: false };
const form = (...actions) =>
  renderToStaticMarkup(
    createElement(ProgramTaskFields, {
      state: [{ type: "programChosen", program }, ...actions].reduce(programTaskReducer, initialProgramTaskState),
      admin: true,
    }),
  );

test("a program has no test accounts only once the answer says so", () => {
  assert.doesNotMatch(form(), /No test accounts saved/);
  assert.match(form({ type: "accountsLoaded", accounts: [] }), /No test accounts saved/);
});

test("an empty time limit is called what it is: none", () => {
  const input = (id) => form().match(new RegExp(`<input[^>]*id="${id}"[^>]*>`))[0];
  assert.match(input("program-task-timeout"), /placeholder="Empty = no limit"/);
  assert.match(input("program-task-workers"), /placeholder="Empty = default"/);
});
