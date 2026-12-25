import { mockHandle } from "../../../../../lib/mock/handler.ts";
import assert from "node:assert/strict";
import test from "node:test";

const save = (method, path, filter) => mockHandle(method, path, JSON.stringify({ name: "demo", filter }));

for (const [method, path] of [
  ["POST", "/notify/channels"],
  ["PATCH", "/notify/channels/1"],
]) {
  test(`mock ${method} refuses a filter id that is not positive, like the server`, async () => {
    await assert.rejects(save(method, path, { task_ids: [0, -1] }), {
      name: "ApiError",
      status: 400,
      message: "invalid task_ids entry 0; IDs must be positive integers",
    });
    await assert.rejects(save(method, path, { asset_ids: [7, -3] }), {
      name: "ApiError",
      status: 400,
      message: "invalid asset_ids entry -3; IDs must be positive integers",
    });
  });

  test(`mock ${method} accepts positive filter ids and a missing filter`, async () => {
    await save(method, path, { task_ids: [1], asset_ids: [] });
    await save(method, path, undefined);
  });
}
