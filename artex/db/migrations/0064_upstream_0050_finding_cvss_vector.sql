-- Optional CVSS v3.1 base vector on findings (#2084). Only the canonical
-- vector string is stored; the base score and qualitative rating are
-- computed from it on read/export and are never stored, so they cannot
-- drift from the vector. NULL = no vector (existing rows, unchanged
-- behavior). Validated server-side, no CHECK (same as findings.status).
ALTER TABLE findings ADD COLUMN IF NOT EXISTS cvss_vector TEXT;
