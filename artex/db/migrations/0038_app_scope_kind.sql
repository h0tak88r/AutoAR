-- Android app scope root: a declared package id (bundle id) for APK surface
-- coverage. It is a coverage root only and never an egress grant.
ALTER TABLE task_scope DROP CONSTRAINT IF EXISTS task_scope_kind_check;
ALTER TABLE task_scope ADD CONSTRAINT task_scope_kind_check
    CHECK (kind IN ('company','root_domain','subdomain','ip','cidr','icp','keyword','app'));
