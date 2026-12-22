-- Index audit cleanup: remove indexes that are prefix duplicates, duplicated by
-- a primary key, or provably unused by the query shapes in this repository.
-- A migration is required in addition to schema.sql edits so existing
-- installations drop the indexes without editing published migration files.

-- Earlier drops hold exclusive locks until commit. Cap each lock wait in
-- this transaction, keeping any shorter operator timeout (milliseconds).
SELECT set_config('lock_timeout', '2s', true)
WHERE (SELECT setting::int FROM pg_settings WHERE name = 'lock_timeout') NOT BETWEEN 1 AND 2000;

-- Usage repair must apply exactly the same checks as the upgrade, but only
-- to the task fallback. Run with the caller's privileges in both cases.
CREATE OR REPLACE FUNCTION artex_cleanup_unused_indexes(usage_only boolean)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    target record;
    original oid;
    ns name;
    temporary_name text;
BEGIN
    FOR target IN
        SELECT * FROM (VALUES
            ('server_logs', 'idx_server_logs_id', 'btree (id DESC)'),
            ('assets', 'idx_av2_c_segment', 'gist (c_segment inet_ops) WHERE (c_segment IS NOT NULL)'),
            ('assets', 'idx_av2_bound_domains', 'gin (bound_domains) WHERE (type = ''ip''::text)'),
            ('tool_usage', 'idx_tool_usage_tool', 'btree (tool_key, ts DESC)'),
            ('llm_usage', 'idx_llm_usage_task', 'btree (task_id)')
        ) AS d(tbl, idx, definition)
        WHERE NOT usage_only OR d.tbl = 'llm_usage'
    LOOP
        original := to_regclass(target.idx);
        CONTINUE WHEN original IS NULL;

        -- Pin the table before deparsing. A concurrent DROP/CREATE can
        -- otherwise invalidate the old OID inside pg_get_indexdef.
        EXECUTE format('LOCK TABLE %I IN ACCESS SHARE MODE', target.tbl);

        -- Skip custom indexes without blocking writers. Repeat the entire
        -- check after locking, since ALTER INDEX can keep the same OID.
        FOR pass IN 1..2 LOOP
            SELECT n.nspname INTO ns
            FROM pg_index i
            JOIN pg_class c ON c.oid = i.indexrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE i.indexrelid = original AND i.indexrelid = to_regclass(target.idx)
              AND i.indrelid = to_regclass(target.tbl)
              AND i.indisvalid AND NOT i.indisunique AND NOT i.indisclustered
              AND c.reltablespace = 0 AND c.reloptions IS NULL
              AND pg_get_indexdef(i.indexrelid) =
                  format('CREATE INDEX %I ON %I.%I USING %s', target.idx, n.nspname, target.tbl, target.definition);
            EXIT WHEN NOT FOUND;

            IF target.tbl = 'llm_usage' AND NOT EXISTS (
                SELECT 1 FROM pg_index i
                JOIN pg_index f ON f.indrelid = i.indrelid
                JOIN pg_class c ON c.oid = i.indexrelid
                JOIN pg_am am ON am.oid = c.relam
                WHERE f.indexrelid = original AND i.indexrelid = to_regclass('idx_llm_usage_model')
                  AND i.indisvalid AND i.indpred IS NULL AND am.amname = 'btree'
                  AND i.indnkeyatts = 2
                  AND pg_get_indexdef(i.indexrelid, 1, false) = 'task_id'
                  AND pg_get_indexdef(i.indexrelid, 2, false) = 'model'
                  AND i.indkey[0] = f.indkey[0] AND i.indclass[0] = f.indclass[0]
                  AND i.indcollation[0] = f.indcollation[0]
            ) THEN
                EXIT;
            END IF;

            IF pass = 2 THEN
                EXECUTE format('DROP INDEX %I.%I', ns, target.idx);
                EXIT;
            END IF;

            EXECUTE format('LOCK TABLE %I.%I IN ACCESS EXCLUSIVE MODE', ns, target.tbl);
            EXIT WHEN to_regclass(format('%I.%I', ns, target.idx)) IS DISTINCT FROM original;
            -- LOCK TABLE does not serialize ALTER INDEX SET. A transactional
            -- rename and rename back take the index lock until commit without
            -- overwriting any options set by the other transaction.
            temporary_name := format('artex_check_%s_%s', original, pg_backend_pid());
            EXIT WHEN to_regclass(format('%I.%I', ns, temporary_name)) IS NOT NULL;
            EXECUTE format('ALTER INDEX %I.%I RENAME TO %I', ns, target.idx, temporary_name);
            EXECUTE format('ALTER INDEX %I.%I RENAME TO %I', ns, temporary_name, target.idx);
        END LOOP;
    END LOOP;
END $$;

SELECT artex_cleanup_unused_indexes(false);
