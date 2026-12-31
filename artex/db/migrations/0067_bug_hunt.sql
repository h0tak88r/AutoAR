-- Whether a hunt leaves out what can only end in a low (the mode Bug hunt). Off is the mode
-- Pentest, which records every weakness: so it stays for the hunts that exist.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS bug_hunt BOOLEAN NOT NULL DEFAULT FALSE;
