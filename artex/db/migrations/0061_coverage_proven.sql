-- Whether something the hunt recorded shows this result. NULL = not known: a row from
-- before this column, or one the engine wrote itself.
ALTER TABLE coverage_ledger_history ADD COLUMN IF NOT EXISTS proven BOOLEAN;
