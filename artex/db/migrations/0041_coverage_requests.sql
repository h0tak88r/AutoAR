-- What the hunt really sent to a recorded route: methods, the methods it knows and
-- never sent, and how many accounts sent them (0 = not known, or nobody signed in).
ALTER TABLE coverage_ledger
  ADD COLUMN IF NOT EXISTS methods TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS missing TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS accounts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE coverage_ledger_history
  ADD COLUMN IF NOT EXISTS methods TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS missing TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS accounts INTEGER NOT NULL DEFAULT 0;
