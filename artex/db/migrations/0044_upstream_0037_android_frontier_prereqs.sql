-- Android frontier prerequisites: entry vector dimension on frontier and ledger
-- cells, a static vs device-required marker on frontier cells, and unique keys
-- that include the vector so two entry vectors on one surface can coexist.
ALTER TABLE coverage_frontier
    ADD COLUMN IF NOT EXISTS vector TEXT NOT NULL DEFAULT '';
ALTER TABLE coverage_frontier
    ADD COLUMN IF NOT EXISTS requires_device BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE coverage_ledger
    ADD COLUMN IF NOT EXISTS vector TEXT NOT NULL DEFAULT '';
ALTER TABLE coverage_ledger_history
    ADD COLUMN IF NOT EXISTS vector TEXT NOT NULL DEFAULT '';

-- Replace the old unique constraints that omitted vector. schema.sql creates the
-- new unique indexes before this migration runs, so this only drops the legacy
-- constraints on upgrades.
DO $$
DECLARE c record;
BEGIN
    FOR c IN
        SELECT con.conname
        FROM pg_constraint con
        WHERE con.conrelid = 'coverage_frontier'::regclass
          AND con.contype = 'u'
          AND (
              SELECT array_agg(a.attname::text ORDER BY u.ord)
              FROM unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord)
              JOIN pg_attribute a
                ON a.attrelid = con.conrelid
               AND a.attnum = u.attnum
               AND NOT a.attisdropped
          ) = ARRAY['task_id', 'surface', 'risk_area', 'actor']
    LOOP
        EXECUTE format('ALTER TABLE coverage_frontier DROP CONSTRAINT %I', c.conname);
    END LOOP;
    FOR c IN
        SELECT con.conname
        FROM pg_constraint con
        WHERE con.conrelid = 'coverage_ledger'::regclass
          AND con.contype = 'u'
          AND (
              SELECT array_agg(a.attname::text ORDER BY u.ord)
              FROM unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord)
              JOIN pg_attribute a
                ON a.attrelid = con.conrelid
               AND a.attnum = u.attnum
               AND NOT a.attisdropped
          ) = ARRAY['task_id', 'surface', 'risk_area']
    LOOP
        EXECUTE format('ALTER TABLE coverage_ledger DROP CONSTRAINT %I', c.conname);
    END LOOP;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS coverage_frontier_task_cell_uidx
    ON coverage_frontier(task_id, surface, risk_area, actor, vector);
CREATE UNIQUE INDEX IF NOT EXISTS coverage_ledger_task_cell_uidx
    ON coverage_ledger(task_id, surface, risk_area, vector);
