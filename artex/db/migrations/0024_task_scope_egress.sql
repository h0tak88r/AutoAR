-- Operator-approved company grants are materialized at approval time.
--
-- task_scope.kind='company' records that the operator approved a company; the
-- concrete domains and CIDRs that grant used to be recomputed from live
-- company_scope and company-attributed assets on every run. The planner can
-- write both (add_company_scope), so one approval followed by a scope write
-- silently widened the task's sandbox egress.
--
-- task_scope_egress freezes the inventory the approval covered. The sandbox
-- proxy reads only this table for company scope; later inventory changes need a
-- new operator decision (re-approving the company refreshes the snapshot).
CREATE TABLE IF NOT EXISTS task_scope_egress (
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (kind IN ('domain','cidr')),
    value      TEXT NOT NULL,
    company_id BIGINT REFERENCES companies(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, kind, value)
);
CREATE INDEX IF NOT EXISTS idx_task_scope_egress_company ON task_scope_egress(company_id);

-- Upgrade: freeze what each already-approved company grant reaches today, so
-- upgraded tasks keep their current egress without gaining future widening.
INSERT INTO task_scope_egress(task_id, kind, value, company_id)
SELECT ts.task_id, 'domain', lower(trim(cs.domain)), cs.company_id
FROM task_scope ts
JOIN company_scope cs ON cs.company_id = ts.company_id
WHERE ts.kind = 'company' AND ts.approved_by_operator = true
  AND cs.kind = 'domain' AND COALESCE(cs.domain, '') <> ''
ON CONFLICT DO NOTHING;

INSERT INTO task_scope_egress(task_id, kind, value, company_id)
SELECT ts.task_id, 'cidr', cs.net::text, cs.company_id
FROM task_scope ts
JOIN company_scope cs ON cs.company_id = ts.company_id
WHERE ts.kind = 'company' AND ts.approved_by_operator = true
  AND cs.kind IN ('ip', 'cidr') AND cs.net IS NOT NULL
ON CONFLICT DO NOTHING;

INSERT INTO task_scope_egress(task_id, kind, value, company_id)
SELECT ts.task_id, 'domain', lower(trim(a.root_domain)), a.company_id
FROM task_scope ts
JOIN assets a ON a.company_id = ts.company_id
WHERE ts.kind = 'company' AND ts.approved_by_operator = true
  AND COALESCE(a.root_domain, '') <> ''
ON CONFLICT DO NOTHING;

INSERT INTO task_scope_egress(task_id, kind, value, company_id)
SELECT ts.task_id, 'domain', lower(trim(a.domain)), a.company_id
FROM task_scope ts
JOIN assets a ON a.company_id = ts.company_id
WHERE ts.kind = 'company' AND ts.approved_by_operator = true
  AND COALESCE(a.domain, '') <> ''
ON CONFLICT DO NOTHING;

INSERT INTO task_scope_egress(task_id, kind, value, company_id)
SELECT ts.task_id, 'cidr', trim(a.ip), a.company_id
FROM task_scope ts
JOIN assets a ON a.company_id = ts.company_id
WHERE ts.kind = 'company' AND ts.approved_by_operator = true
  AND COALESCE(a.ip, '') <> ''
ON CONFLICT DO NOTHING;
