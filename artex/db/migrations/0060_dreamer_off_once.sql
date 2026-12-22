-- AutoAR 7.1.0 and 7.1.1 switched the Dreamer on for every hunt, and nobody had asked for
-- it. From here on it also works on finished hunts, so it goes off once in those. Whoever
-- wants it switches it on again in the hunt's Dreamer tab.
UPDATE task_dreamer_state s SET enabled = false, revision = s.revision + 1
FROM tasks t WHERE t.id = s.task_id AND s.enabled AND t.status NOT IN ('running', 'created');
