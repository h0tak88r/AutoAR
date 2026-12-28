import {
  excerptKey,
  isCurrentSearch,
  loadFullGoal,
  matchesTaskSearch,
  NO_TASK_SEARCH,
  shownGoal,
  startTaskSearch,
} from "./task-list.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

const EXCERPT = 300;
const goals = {
  1: `${"Check https://shop.example.com. ".repeat(400)}Last word: ZebraFinch`,
  2: "Short goal about the API",
  3: `Start with Login ${"x ".repeat(5000)}`,
};
const full = Object.entries(goals).map(([id, goal]) => ({
  id: `t${id}`,
  name: id === "2" ? "Zebra crossing" : "",
  category_name: id === "3" ? "Retail" : undefined,
  description: `Shop ${id}`,
  goal,
}));
const listed = full.map((task) =>
  task.goal.length > EXCERPT
    ? { ...task, goal: `${task.goal.slice(0, EXCERPT)}…`, goal_truncated: true, goal_hash: `hash ${task.id}` }
    : task,
);
// What GET /api/tasks/search does.
const server = async (q) =>
  full.filter((task) => task.goal.toLowerCase().includes(q.trim().toLowerCase())).map((task) => task.id);
// The filter of the page while the list still had full goals.
const before = (text) => {
  const q = text.trim().toLowerCase();
  return full
    .filter((task) =>
      [task.name, task.category_name ?? "", task.description, task.goal, task.id].some((value) =>
        value.toLowerCase().includes(q),
      ),
    )
    .map((task) => task.id);
};
const run = (text, tasks, search) =>
  new Promise((resolve) => {
    startTaskSearch(text, excerptKey(tasks), search, resolve);
  });

test("the search finds the same tasks as with full goals in the list", async () => {
  for (const text of [
    "zebra",
    "ZEBRAFINCH",
    " login ",
    "x x x",
    "short goal",
    "retail",
    "t3",
    "shop 1",
    "nothing",
    "…",
    "",
  ]) {
    const search = await run(text, listed, server);
    assert.deepEqual(
      listed.filter((task) => matchesTaskSearch(task, search)).map((task) => task.id),
      before(text),
      text,
    );
  }
});

test("typing sends one request, and a cancelled search reports nothing", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const asked = [];
  const results = [];
  const signals = [];
  let answer;
  const search = (q, signal) => {
    asked.push(q);
    signals.push(signal);
    return new Promise((resolve) => {
      answer = resolve;
    });
  };
  let cancel = () => undefined;
  const type = (text) => {
    cancel();
    cancel = startTaskSearch(text, excerptKey(listed), search, (r) => results.push(r.query));
  };
  for (const text of ["z", "ze", "zeb", "zebr", "Zebra"]) {
    type(text);
    t.mock.timers.tick(100);
  }
  assert.deepEqual(asked, []);
  t.mock.timers.tick(200);
  assert.deepEqual(asked, ["Zebra"]);
  type("Zebra f");
  assert.equal(signals[0].aborted, true);
  answer(["t1"]);
  await new Promise(setImmediate);
  assert.deepEqual(results, []);
  t.mock.timers.tick(300);
  answer(["t1"]);
  await new Promise(setImmediate);
  assert.deepEqual(asked, ["Zebra", "Zebra f"]);
  assert.deepEqual(results, ["zebra f"]);
});

test("no request without a query or without an excerpt in the list", async () => {
  assert.equal(await run("  ", listed, assert.fail), NO_TASK_SEARCH);
  const search = await run("api", [listed[1]], assert.fail);
  assert.equal(matchesTaskSearch(listed[1], search), true);
});

test("a failed goal search is reported and still matches the other fields", async () => {
  const partial = await run("zebra", listed, async () => Promise.reject(Error("offline")));
  assert.equal(partial.error, "offline");
  assert.equal(isCurrentSearch(partial, "zebra", excerptKey(listed)), true);
  assert.deepEqual(
    listed.filter((task) => matchesTaskSearch(task, partial)).map((task) => task.id),
    ["t2"],
  );
});

test("a result counts only for its own query and goals", async () => {
  const key = excerptKey(listed);
  const search = await run("Zebra", listed, server);
  assert.equal(search.error, undefined);
  assert.equal(isCurrentSearch(search, "Zebra", key), true);
  assert.equal(isCurrentSearch(search, " zebra ", key), true);
  assert.equal(isCurrentSearch(search, "zebr", key), false);
  assert.equal(isCurrentSearch(search, "", key), false);
  // Same query, but a goal behind an excerpt was changed.
  const changed = excerptKey(listed.map((task) => (task.goal_truncated ? { ...task, goal_hash: "other" } : task)));
  assert.equal(isCurrentSearch(search, "zebra", changed), false);
  // Without a query every task matches, whatever its goal is.
  assert.equal(isCurrentSearch(NO_TASK_SEARCH, " ", key), true);
  assert.equal(isCurrentSearch(NO_TASK_SEARCH, "zebra", key), false);
  assert.equal(isCurrentSearch(await run("api", [listed[1]], assert.fail), "api", ""), true);
});

test("case is folded as on the server, also for a complete goal", async () => {
  // Each group is one text to the server (foldGoal in server/task_list.go).
  for (const group of [
    ["İstanbul", "istanbul", "ISTANBUL", "i\u0307stanbul"],
    ["ΛΟΓΟΣ", "λογος", "λογοσ"],
  ]) {
    for (const goal of group) {
      for (const text of group) {
        const task = { ...listed[1], goal: `check ${goal} now` };
        assert.equal(matchesTaskSearch(task, await run(text, [task], assert.fail)), true, `${text} in ${goal}`);
        const named = { ...listed[1], name: goal };
        assert.equal(matchesTaskSearch(named, await run(text, [named], assert.fail)), true, `${text} as name ${goal}`);
      }
    }
  }
});

test("the full goal is loaded only for an excerpt", async () => {
  const asked = [];
  const fetchTask = async (id) => {
    asked.push(id);
    return full.find((task) => task.id === id);
  };
  assert.equal(await loadFullGoal(listed[0], fetchTask), goals[1]);
  assert.equal(await loadFullGoal(listed[1], fetchTask), goals[2]);
  assert.deepEqual(asked, ["t1"]);
  await assert.rejects(
    loadFullGoal(listed[0], async () => Promise.reject(Error("offline"))),
    /offline/,
  );
});

test("only a changed goal repeats the search, not new activity or another order", () => {
  const key = excerptKey(listed);
  assert.equal(excerptKey(listed.map((task) => ({ ...task, last_activity_unix: 1 })).reverse()), key);
  // Also when only text after the excerpt changed.
  assert.notEqual(
    excerptKey(listed.map((task) => (task.goal_truncated ? { ...task, goal_hash: "other" } : task))),
    key,
  );
  assert.notEqual(excerptKey(listed.slice(1)), key);
  assert.equal(excerptKey([listed[1]]), "");
});

test("a loaded goal is shown until the goal changes, also behind the excerpt", () => {
  const loaded = { hash: listed[0].goal_hash, goal: goals[1] };
  assert.equal(shownGoal(listed[0], undefined), listed[0].goal);
  assert.equal(shownGoal(listed[0], loaded), goals[1]);
  assert.equal(shownGoal({ ...listed[0], goal_hash: "other" }, loaded), listed[0].goal);
  assert.equal(shownGoal(listed[1], loaded), goals[2]);
});
