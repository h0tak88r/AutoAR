-- Built-in objective templates (#2086): mark the seeded task templates so the
-- UI can label them. Existing templates are user-created, hence default false.
-- schema.sql carries the same column for a fresh install.
ALTER TABLE task_templates ADD COLUMN IF NOT EXISTS builtin BOOLEAN NOT NULL DEFAULT false;
