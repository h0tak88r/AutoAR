-- Whether the program of a hunt allows no accounts. Off is the usual hunt, which may sign in and
-- ask a person for an account: so it stays for the hunts that exist.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS no_accounts BOOLEAN NOT NULL DEFAULT FALSE;
