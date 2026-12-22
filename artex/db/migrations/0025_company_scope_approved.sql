-- Operator-only approval flag on company_scope rows.
--
-- An operator company approval copies the company's inventory into
-- task_scope_egress. That inventory used to include company-attributed assets
-- and every company_scope row, both of which the agent can write
-- (insert_assets, add_company_scope), so the next operator selection or
-- re-approval promoted agent-chosen hosts into the sandbox egress allowlist.
-- The snapshot now copies only company_scope domain and IP/CIDR rows with
-- approved_by_operator=true. Operator API writes set it; add_company_scope and
-- the ScopeSentry sync leave it false.
ALTER TABLE company_scope ADD COLUMN IF NOT EXISTS approved_by_operator BOOLEAN NOT NULL DEFAULT FALSE;

-- Backfill: rows that exist before this migration keep granting egress on the
-- next approval, as they did before. Their origin is not recorded, so they are
-- all treated as operator-approved.
UPDATE company_scope
SET approved_by_operator = TRUE
WHERE approved_by_operator = FALSE;
