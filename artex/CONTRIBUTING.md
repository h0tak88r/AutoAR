# Contributing

[Deutsch](CONTRIBUTING.de.md)

## First contribution

- **Share feedback.** Check [open issues](https://github.com/BaaRai/ARTEX/issues) for the same problem or proposal and add any new details there. For a new idea, explain what you were trying to do and what would make it easier.
- **Report a problem.** Include a short reproduction and the relevant environment. For a UI issue, a sanitized screenshot and the browser version can help. Remove credentials, private URLs, and sensitive task data before posting.
- **Report a security issue.** Do not open a public issue for a vulnerability; follow [SECURITY.md](SECURITY.md) to report it privately.
- **Send a small change.** A documentation correction or a focused UI improvement is a good place to start. Check [open pull requests](https://github.com/BaaRai/ARTEX/pulls) for overlapping work and refer to the relevant issue in your PR so readers can find the discussion.

## Pull requests

- **At most 7 open pull requests per contributor.** The repository enforces this with GitHub's pull request creation limit, drafts included: when you reach it, close or merge one before opening another. Review is manual, one change at a time, so a larger batch makes the queue unmanageable and slows everyone down, including you. If you have more changes queued, open one issue that lists them and wait for the current ones to be reviewed.
- **One focused change per PR.** If a change has independent parts, split it into a small number of PRs and say in each description what the other parts depend on.
- **Keep each PR reviewable.** Split independent parts and say in each description what the other parts depend on. Aim for one coherent change per PR, not an arbitrary line count. A large mechanical change (localization files, documentation, generated code, test fixtures) is fine when a key-parity check, a schema check or a test verifies it; say how you verified it. If a PR is too large to review or audit reliably, it is parked with the `feature` label and we ask you to split it by subsystem. The PR is the unit of review, not the unit of the feature.
- **Security, concurrency and database changes stay small.** They are reviewed line by line, with an automated audit pass before merge; split early and keep the risky part isolated.
- **Every PR gets a first answer.** A parked PR stays open; address the split request and ask for review again. Duplicate or superseded PRs are closed with the reason and the number of the PR that replaces them.
- **First come, first served on overlapping work.** When two or more PRs address the same issue or the same fix, the earliest one gets the first chance. Post the review findings on that PR and give its author time to address them. Merge a later duplicate, or open a maintainer-side replacement, only if the earlier PR is abandoned or cannot be fixed. When you replace it, say so in the closing comment and credit the original author.
- **Describe the change.** State the problem, the behavior change and what you tested. A pull request with no description is a request for changes.
- **Provider support stays generic.** Any OpenAI- or Anthropic-compatible endpoint works through a model profile; provider convenience goes in as a neutral preset (name and base URL) or a docs recipe, with no vendor logos, promotional codes, baked vendor endpoints, or vendor-specific environment variables. A new wire format needs a schema migration, a profile save/load test, and a live connection test.

## Checking the web app

Use Node 22 and run `bash scripts/verify.sh --web-only --keep-going` from the
repository root. This checks TypeScript and runs every `test:*` script in
`web/package.json`. The failure summary gives the command to rerun each
failed check. Omit `--keep-going` to stop at the first failure.

Add `--full` for Biome and the static build. Use a checkout with LF line
endings for Biome and a POSIX shell for the static build. To reproduce a
clean CI install, run `(cd web && npm ci)` first. The verifier reuses an
existing `web/node_modules` unless the lockfile is newer.

For each new `test:*` script, add a matching `npm run test:…` step to the
`web` job in `.github/workflows/ci.yml`. Run `bash scripts/test-verify.sh`
to check that the local and CI commands agree without installing dependencies.

## Checking Go dependencies

The main CI job and release builds use the Go version in `go.mod`. Before building, CI and
`scripts/verify.sh --go-only` run `go mod tidy -diff` to report stale module
files and `go mod verify` to check the downloaded module cache for changes.
If the first check shows a diff, run `go mod tidy` with the project's Go version
and review the changes to `go.mod` and `go.sum` together. If every line of
`go.sum` shows up as changed in an existing Windows checkout, save it with LF
line endings and repeat the check.

## Updating Docker image pins

The Dockerfile and the PostgreSQL service in `docker-compose.yml` use a readable tag followed
by a digest. Review these pins regularly for upstream security updates. When refreshing a pin,
run `docker buildx imagetools inspect <image>:<tag>` and use the top-level index digest. Check
that the index includes `linux/amd64` and `linux/arm64` before proposing the update. Record the
old and new digests in the PR so reviewers can verify the change.

## Issues

- One problem per issue. Include the version or commit, what you ran and what you expected.

## Security

- Do not open a public issue for a vulnerability in ARTEX itself. Follow the [private reporting instructions](SECURITY.md#reporting-a-vulnerability).
