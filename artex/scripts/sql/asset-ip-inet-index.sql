-- Optional for large asset stores. Run with psql in autocommit mode.
\set ON_ERROR_STOP on
SET lock_timeout = '5s';
SET statement_timeout = '10min';

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_av2_ip_inet
    ON assets USING gist (try_inet(ip) inet_ops)
    WHERE ip IS NOT NULL;

-- IF NOT EXISTS also accepts an interrupted build or an unrelated index.
-- Leave either untouched and tell the operator to inspect it.
DO $$
BEGIN
    -- Keep pg_get_indexdef output stable without changing the caller's session.
    SET LOCAL quote_all_identifiers = off;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_index i
        JOIN pg_class t ON t.oid = i.indrelid
        JOIN pg_namespace n ON n.oid = t.relnamespace
        WHERE i.indrelid = 'assets'::regclass
          AND i.indexrelid = to_regclass(format('%I.idx_av2_ip_inet', n.nspname))
          AND i.indisvalid AND i.indisready
          AND pg_get_indexdef(i.indexrelid) = format(
              'CREATE INDEX idx_av2_ip_inet ON %I.assets USING gist (try_inet(ip) inet_ops) WHERE (ip IS NOT NULL)', n.nspname)
    ) THEN
        RAISE EXCEPTION 'idx_av2_ip_inet is invalid or has an unexpected definition. See scripts/sql/README.md';
    END IF;
END $$;
