-- Port-level granularity for task scope (0 = all ports, 1..65535 = exact port).
ALTER TABLE task_scope ADD COLUMN IF NOT EXISTS port INTEGER NOT NULL DEFAULT 0;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'task_scope'::regclass
          AND conname = 'task_scope_port_check'
    ) THEN
        ALTER TABLE task_scope ADD CONSTRAINT task_scope_port_check
            CHECK (port >= 0 AND port <= 65535);
    END IF;
END $$;
DROP INDEX IF EXISTS uq_task_scope_v2;
CREATE UNIQUE INDEX IF NOT EXISTS uq_task_scope_v3 ON task_scope(
    task_id, kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(company_id,0), COALESCE(value,''), port);
