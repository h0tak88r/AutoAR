-- What the report of a finding was written from. checks_shown: the later checks
-- (db/autoar_later_checks.go) its writer was shown, retests with their negative id;
-- checks_seen stood for all of them before and still counts for older reports.
-- report_proof_id: the bound exchange it quotes. report_lead: it is the report of a
-- lead, also after a retest reproduced the finding.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS checks_shown BIGINT[] NOT NULL DEFAULT '{}';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS report_proof_id BIGINT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS report_lead BOOLEAN NOT NULL DEFAULT false;
UPDATE findings SET report_lead = true WHERE verification_note LIKE 'Lead: %' OR report ~* '\n#{1,4} *missing proof';
