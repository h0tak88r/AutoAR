import { createInitialFindingsPageState, findingsPageReducer } from "./findings-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = createInitialFindingsPageState()) => actions.reduce(findingsPageReducer, state);

test("preferences restore filters and view and mark hydration", () => {
  const s = reduce([{ type: "preferencesRestored", view: "grouped", filters: { severity: "high", sort: "time" } }]);
  assert.equal(s.view, "grouped");
  assert.equal(s.filters.severity, "high");
  assert.equal(s.filters.sort, "time");
  assert.equal(s.filters.status, "all");
  assert.equal(s.preferencesHydrated, true);
  const empty = reduce([{ type: "preferencesRestored", filters: {} }]);
  assert.equal(empty.view, "flat");
  assert.equal(empty.preferencesHydrated, true);
});

const browsed = (edit) => [
  { type: "assetScopeSelected", scope: "host:a" },
  { type: "groupPagination", action: { type: "pagination/pageChanged", page: 3 } },
  { type: "pagination/pageChanged", page: 4 },
  { type: "groupToggled", key: "7", open: true },
  { type: "groupPageChanged", key: "7", page: 2, pageSize: 10 },
  { type: "rowExpanded", key: "finding:1", findingId: "1", edit },
];

test("a filter change resets pagination and expansion in the same update, but keeps the edit buffer", () => {
  const edit = { name: "x", vulnclass: "xss", severity: "high" };
  const s = reduce([...browsed(edit), { type: "filterChanged", patch: { severity: "high" } }]);
  assert.equal(s.filters.severity, "high");
  assert.equal(s.groupPagination.page, 1);
  assert.equal(s.grouped.expanded.size, 0);
  assert.deepEqual(s.grouped.pages, {});
  assert.equal(s.pagination.page, 1);
  assert.equal(s.asset.scope, null);
  assert.equal(s.expandedRow.key, null);
  assert.equal(s.expandedRow.edit, edit);
});

test("finding deletion drops it from the selection and collapses its row", () => {
  const s = reduce([
    { type: "selectionToggled", ids: ["f1", "f2"], checked: true },
    { type: "rowExpanded", key: "finding:f1", findingId: "f1", edit: { name: "", vulnclass: "", severity: "low" } },
    { type: "findingDeleted", findingId: "f1", rowKey: "finding:f1" },
  ]);
  assert.deepEqual([...s.selection], ["f2"]);
  assert.equal(s.expandedRow.key, null);
  const other = reduce([
    { type: "rowExpanded", key: "finding:f2", findingId: "f2", edit: { name: "", vulnclass: "", severity: "low" } },
    { type: "findingDeleted", findingId: "f1", rowKey: "finding:f1" },
  ]);
  assert.equal(other.expandedRow.key, "finding:f2");
});

test("export dialog defaults its scope to the selection", () => {
  assert.equal(reduce([{ type: "exportOpened" }]).exportDialog.scope, "filtered");
  const s = reduce([
    { type: "exportDialogChanged", patch: { scope: "all" } },
    { type: "selectionToggled", ids: ["a"], checked: true },
    { type: "exportOpened" },
  ]);
  assert.equal(s.exportDialog.open, true);
  assert.equal(s.exportDialog.scope, "selected");
});

test("editChanged accepts values and functional updates", () => {
  const s = reduce([
    { type: "rowExpanded", key: "k", findingId: "k", edit: { name: "a", vulnclass: "xss", severity: "low" } },
    { type: "editChanged", edit: (e) => (e ? { ...e, name: "b" } : e) },
  ]);
  assert.equal(s.expandedRow.edit.name, "b");
  const collapsed = reduce([{ type: "rowCollapsed" }], s);
  assert.equal(collapsed.expandedRow.key, null);
  assert.equal(collapsed.expandedRow.edit, null);
  assert.equal(findingsPageReducer(collapsed, { type: "editChanged", edit: (e) => e }), collapsed);
});

test("typing in the search box does not reset; the debounced query does", () => {
  const s = reduce([...browsed({}), { type: "filterChanged", patch: { search: " sqli " } }]);
  assert.equal(s.pagination.page, 4);
  const debounced = reduce([{ type: "searchDebounced" }], s);
  assert.equal(debounced.filters.query, "sqli");
  assert.equal(debounced.pagination.page, 1);
});

test("a company switch resets the views and selection; the same company keeps the state", () => {
  const s = reduce([...browsed({}), { type: "selectionToggled", ids: ["f1"], checked: true }]);
  assert.equal(reduce([{ type: "companyChanged", company: undefined }], s), s);
  const switched = reduce([{ type: "companyChanged", company: "2" }], s);
  assert.equal(switched.company, "2");
  assert.equal(switched.pagination.page, 1);
  assert.equal(switched.asset.scope, null);
  assert.deepEqual([...switched.selection], []);
});

test("picking another asset node returns to page 1", () => {
  const s = reduce([
    { type: "pagination/pageChanged", page: 4 },
    { type: "assetScopeSelected", scope: "host:b" },
  ]);
  assert.equal(s.asset.scope, "host:b");
  assert.equal(s.pagination.page, 1);
});
