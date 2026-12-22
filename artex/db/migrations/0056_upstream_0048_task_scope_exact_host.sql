-- A hostname approved at the target gate is that host only. subdomain and
-- root_domain stay suffixes; storing the approved name as one of those would
-- also allow every name under it.
ALTER TABLE task_scope DROP CONSTRAINT IF EXISTS task_scope_kind_check;
ALTER TABLE task_scope ADD CONSTRAINT task_scope_kind_check
    CHECK (kind IN ('company','root_domain','subdomain','exact_host','ip','cidr','icp','keyword','app'));
