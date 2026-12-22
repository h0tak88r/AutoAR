-- AutoAR mode: the program a template is for ({"platform","handle","name"}), NULL = none.
ALTER TABLE task_templates ADD COLUMN IF NOT EXISTS program JSONB;
