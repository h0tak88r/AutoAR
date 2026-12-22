# Dreamer task settings

Dreamer is off by default. Opening the tab only reads the current setting.
Saving an enabled switch allows Dreamer to add unverified facts or open intents
without further approval. These can affect later steps. On a completed task,
Dreamer reviews the remaining unprocessed records and stops when caught up.
Disabling Dreamer keeps existing records. Graph details label Dreamer facts as
unverified and preserve the original state in the raw data.

Reload refreshes the setting, daily attempts, token totals and last completion.
Save sends the last known revision to `PUT /api/tasks/{id}/dreamer/settings`
(#1307). A conflict reloads the current value for review. Other save errors
trigger one read to check for a lost response. A failed read disables editing
until reload. Switching tasks cancels pending requests.

Run `web/scripts/dreamer-settings-browser.py` against a static build at
`ARTEX_TEST_URL` to check the controls and graph labels with fixture APIs.
