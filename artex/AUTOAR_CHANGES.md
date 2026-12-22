# Changes in this copy of ARTEX

This is a modified copy of [ARTEX](https://github.com/Autumn-27/artex) v0.7.2, changed on 2026-12-22 to run as the
hunt engine of AutoAR. It stays under the GNU AGPL v3 (see `LICENSE`).

The server changes apply only when `AUTOAR_HUNT_SECRET` is set. Without it the server works like upstream v0.7.2.

- **Sign-in:** only requests signed by AutoAR are accepted (`server/autoar_identity.go`). The password login, setup,
  change-password and logout routes answer 404. The secret needs at least 32 characters.
- **Roles:** a third route permission, `Admin`, covers the engine's configuration, stored secrets, and code or network
  access outside a task. Members keep every hunting feature. They do not see how custom tools and traffic hooks are
  written, and browse only the files of tasks and chats. The passwords of test accounts, in the usual encodings too,
  are hidden from them in activity, model records, traffic, commands, approvals, chats and finding evidence, also after
  the account was changed or deleted (migration `0039`). Members sync assets, but only an admin sees and sets the
  address and the key of the data source. Agents can change the configuration only in a chat turn an admin sent.
- **Tasks:** each task stores who started it and in which role, and why the engine paused it (migration `0037`).
- **Models:** requests to `AUTOAR_URL` carry the task, the agent and the role of the person the work is for: in a
  chat turn its author, otherwise whoever started the task. That
  origin is the one private model address, and the one loopback MCP address, that is allowed. Context summaries use
  the worker's model, and the background reviewer has an agent row, `dreamer`, so a model can be chosen for it.
- **Restarts:** running tasks resume about 20 seconds after a start, one after the other. A task resumed 3 times within
  6 hours without progress is paused with a reason.
- **Prompts:** a fixed block of hunting rules follows the prompts of the goals, planner, worker, main and chat agents
  (`agent/hunting_rules.go`).
- **Updates:** the check for new ARTEX releases is always off.
