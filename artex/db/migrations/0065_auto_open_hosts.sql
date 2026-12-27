-- Whether a new host that the hunt asks for opens without a person. Off for every hunt.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS auto_open_hosts BOOLEAN NOT NULL DEFAULT FALSE;
