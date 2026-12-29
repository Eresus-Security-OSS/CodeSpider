# Configuration Reference

CodeSpider is configured via a YAML file (see [`codespider.example.yaml`](../codespider.example.yaml)).

The daemon accepts `--strict-config` to opt into stricter validation. Strict
mode is preserved during SIGHUP reloads; without the flag, legacy-compatible
loading remains unchanged. The same behavior is available to Go callers through
`config.LoadStrictFromFile(path)`. It reports unknown sections and keys with
their source line and field name, without echoing configured values. Strict mode
also rejects empty scalar assignments, scalar/list type mismatches, and malformed
quoted scalars or trailing content; inline lists use brackets, while block lists
remain supported.

Config file resolution order:
1. `-f <path>` CLI flag (`./codespider -f /etc/codespider/codespider.yaml`)
2. `CODESPIDER_CONFIG_PATH` environment variable
3. `./codespider.yaml` or `./codespider.yml` in the current working directory

String values support optional `${ENV_VAR}` expansion (for example, `api_key: "${LLM_API_KEY}"`).
Daemon YAML configuration files are limited to 1 MiB (1,048,576 bytes). Files
larger than this are rejected before YAML parsing; files at the limit are accepted.
This conservative bound keeps configuration loading bounded without changing the
supported YAML keys or defaults.

Select the forge with `forge.provider`. Existing configurations that omit this
key continue to use Gitea. GitHub configurations need either a static
`github.token` or GitHub App credentials, plus the webhook secret. Forge tokens
are also used for HTTPS git operations.

## Daemon YAML Keys

| Key | Default | Required | Description |
| --- | --- | --- | --- |
| `server.listen_addr` | `:8080` | No | HTTP listen address for webhooks and health endpoints |
| `server.admin_token` | `""` | Recommended | Optional Bearer/Basic token protecting `/`, `/status`, `/metrics`, `/events`, and `/api/dry-run` |
| `forge.provider` | `gitea` | No | Forge backend: `gitea` or `github` |
| `forge.repos` | `[]` | No | Optional `owner/repo` allowlist for reconciliation; empty discovers repos accessible to the configured token |
| `forge.skip_draft_prs` | `true` | No | Skip draft and WIP pull requests |
| `forge.ignore_bot_prs` | `true` | No | Skip PRs authored by bots |
| `forge.sticky_summary` | `true` | No | Maintain one updated summary comment per PR |
| `forge.require_collaborator_for_fix` | `true` | No | Require collaborator permission before executing `/fix` |
| `gitea.base_url` | — | Required for Gitea | Base URL of your Gitea instance (e.g. `https://gitea.example.com`) |
| `gitea.token` | — | Required for Gitea | API token for the Gitea bot account |
| `gitea.webhook_secret` | `""` | Recommended | HMAC-SHA256 secret configured in Gitea webhooks |
| `gitea.bot_username` | `codespider` | No | Legacy Gitea alias for bot mention detection and self-loop prevention; use `github.bot_username` for GitHub |
| `gitea.repos` | `[]` | No | Legacy Gitea alias for the reconciliation allowlist; prefer `forge.repos` |
| `gitea.skip_draft_prs` | `true` | No | Legacy alias for `forge.skip_draft_prs` |
| `gitea.ignore_bot_prs` | `true` | No | Legacy alias for `forge.ignore_bot_prs` |
| `gitea.sticky_summary` | `true` | No | Legacy alias for `forge.sticky_summary` |
| `gitea.require_collaborator_for_fix` | `true` | No | Legacy alias for `forge.require_collaborator_for_fix` |
| `github.api_url` | `https://api.github.com` | No | GitHub REST API base URL; GitHub Enterprise Server commonly uses `https://HOST/api/v3` |
| `github.token` | — | Required unless GitHub App credentials are configured | Static GitHub token used for API requests and HTTPS git operations |
| `github.app_id` | — | No | GitHub App ID; configure together with installation ID and private key path to enable installation-token refresh |
| `github.installation_id` | — | No | GitHub App installation ID |
| `github.app_private_key_path` | — | No | Path to an RSA PEM private-key file mounted as a secret; installation tokens are refreshed automatically |
| `github.webhook_secret` | — | Required for GitHub | Secret configured on the GitHub webhook; invalid signatures are rejected |
| `github.bot_username` | `codespider` | No | Bot login used for mentions and self-loop prevention (GitHub App bots usually end in `[bot]`) |
| `github.repos` | `[]` | No | GitHub-specific reconciliation allowlist; `forge.repos` takes precedence when set |
| `llm.provider` | `openai-compatible` | No | `openai-compatible` or [Infistar](infistar.md) (`infistar`) |
| `llm.base_url` | `https://api.openai.com/v1` or `https://infistar.ai/v1` | No | Custom base URL for `openai-compatible`; Infistar allows only the official international and mainland China HTTPS bases |
| `llm.api_key` | `""` | Recommended for generic endpoints | Bearer token for `openai-compatible`. For Infistar, inject `INFISTAR_API_KEY` or use `llm.infistar_api_key_file` |
| `llm.infistar_api_key_file` | `""` | No | Infistar only. Path to a private regular secret file (0400 or 0600 recommended); overrides `INFISTAR_API_KEY` |
| `llm.model` | `gpt-5` for generic endpoints; no Infistar default | Required for Infistar reviews | Exact primary model ID, with Chat Completions and tool support |
| `llm.stream` | `false` | No | Infistar only. Enable for the primary model after confirming it streams chat and tool calls |
| `llm.max_output_tokens` | `0` | No | Infistar only. Sends `max_tokens` for the primary model; `0` omits it |
| `llm.fast_model` | `""` | No | Optional fast/low-cost model for small PRs (<=50 lines), `/summary`, and `/ci` |
| `llm.timeout_seconds` | `120` | No | Generic per-attempt HTTP timeout. For Infistar, bounds the entire call including any `429` wait (1 to 900 seconds) |
| `llm.max_retries` | `2` | No | Transient LLM retries. Infistar retries only a rejected HTTP `429` on the current turn, not ambiguous failures or partial streams |
| `llm.reasoning_effort` | `""` (omitted) | No | `none`, `minimal`, `low`, `medium`, or `high`. Leave empty unless the endpoint and model support the value. Infistar applies it only to the primary model |
| `agent.max_steps` | `12` | No | Max tool-calling turns per PR run |
| `agent.job_timeout_seconds` | `300` | No | Wall-clock budget for one PR review job, 30 to 7200. Raise it for slow self-hosted models; it is separate from `llm.timeout_seconds`, which only bounds a single LLM request. |
| `agent.max_tokens_per_run` | `32000` | No | Token budget cap per PR run |
| `agent.skills_dir` | `./skills` | No | Directory containing `<skill>/SKILL.md` folders |
| `agent.default_skills` | `[security, code-quality, testing]` | No | Named review playbooks to start with. Automatic PR reviews also add playbooks matching changed paths. |
| `agent.enable_write` | `false` | No | Enables `write_file`, `edit_file`, and `commit_and_push` tools |
| `agent.adversarial_security` | `true` | No | Enables Blue-Team verification pass to refute false-positive inline findings before submission |
| `agent.enable_proof_of_bug` | `false` | No | Enables isolated `run_proof_test` (`go test -race`) verification inside PR worktrees |
| `alert.webhook_url` | `""` | No | Optional Slack/Discord/webhook URL notified on critical or secret-scan findings |
| `daemon.data_dir` | `./data` | No | Directory for git mirrors, worktrees, review queue, and `state.json` |
| `daemon.workers` | `2` | No | Number of concurrent PR review workers |
| `daemon.queue_size` | `128` | No | Maximum jobs waiting for workers (1 to 10000). Restart the daemon to apply changes. |
| `daemon.repo_concurrency` | `1` under contention | No | Preferred concurrent workers per repository when other repositories are waiting. Idle workers can still be used. |
| `daemon.daily_review_tokens` | `0` (off) | No | Daily automatic review token budget per repository, reset at midnight UTC. All tokens from a review are charged to the UTC day when it finishes. |
| `daemon.daily_review_seconds` | `0` (off) | No | Daily automatic review wall-time budget per repository, reset at midnight UTC. A review spanning midnight charges only the portion of elapsed time after midnight to its completion day. |
| `alert.ops_interval_seconds` | `0` (off) | No | Operations alert check interval. Requires `alert.webhook_url`. |
| `alert.ops_queue_age_seconds` | `0` (off) | No | Alert threshold for sustained queue age. |
| `alert.ops_upstream_streak` | `0` (off) | No | Consecutive upstream failures that trigger an alert. |
| `daemon.reconcile_interval_seconds` | `300` | No | Interval for periodic reconciliation; `0` disables it. Maximum: `9223372036` seconds (the largest whole-second duration representable by Go's `time.Duration`). |
| `daemon.update_check_hours` | `0` (off) | No | Hours between checks for a newer release tag on `api.github.com`. `0` disables it, so the daemon makes no outbound update calls. When enabled, a newer release is logged once and exposed under `update` in `/status`. Needs a release or image build that stamps a version (see below); development builds are never compared. |
| `daemon.log_level` | `info` | No | Log level (`debug`, `info`, `warn`, `error`) |

Compare `queue_depth` with `queue_capacity` in `/status`, or
`codespider_queue_depth` with `codespider_queue_capacity` in `/metrics`, to
monitor queue saturation. Automatic review requests for the same PR and head
commit share one job while that job is queued or running, even when the queue
is full. Requests for new commits and explicit commands still need a free slot.
A failed review can be requested again once its job finishes.

When a delivery cannot be queued because the queue is full or storage cannot
save it, `/webhook` returns `503 Service Unavailable` with `Retry-After: 30`.
This is a hint, not a guarantee that the forge will resend the delivery.
If it does not, redeliver it from the forge or let reconciliation pick up
the open PR. A delivery coalesced with an existing job still returns `202`.

Prometheus `codespider_webhooks_total` distinguishes `queue_full` from
`queue_storage_error`. `/status` reports their combined count as
`metrics.webhooks_deferred`, plus `queue_oldest_age_seconds` and
`queue_disk_errors`.

### Review playbooks

The default `security`, `code-quality`, and `testing` playbooks guide ordinary
reviews. A repository's trusted `review.skills` list can replace that starting
set. CodeSpider then adds playbooks matching files in the filtered diff for
automatic PR reviews. This loads `api-contracts` for OpenAPI and protocol
schemas, `migrations-db` for SQL or migration paths, and `iac-supply-chain` for
container, deployment, workflow, or dependency files. To use `performance`,
`concurrency`, `chaos-resilience`, or `redteam-adversarial`, select them by name.

For a custom playbook in `agent.skills_dir`, `paths` is an optional
case-insensitive list. A glob without `/` matches the filename at any depth
(`*.sql`); a glob with `/` matches the repo-relative path (`api/*.proto`).
A literal directory ending in `/` matches descendants under those whole path
components (`migrations/`). Without `paths`, select the playbook by name.
Recommended tools in skill metadata do not grant any tool permissions.

### Queue recovery

The daemon writes automatic review requests with a known commit to
`review-queue/` under `daemon.data_dir` before acknowledging a webhook.
Keep this directory on a persistent volume and use it with one daemon instance
at a time. The queue stores only repository, PR number, and commit, not PR
text, credentials, or comment commands.

After a restart, the daemon reloads unfinished reviews in their saved order.
It checks the live PR before reviewing; closed PRs, changed commits, and
commits already recorded as reviewed are not republished. If the configured
queue size is reduced, saved jobs are still restored; new jobs wait for queue
space. Jobs are isolated by forge provider and API URL.

A restart can retry a review interrupted mid-run. Automatic fallback summaries
are updated by commit marker. An existing formal review with matching commit,
marker, and bot author is reused rather than posted again. Manual commands
are not replayed.

Durable automatic jobs retry transient upstream failures twice, after 1 and
2 seconds. Before retrying, the worker checks that the PR is still open and
the commit is unchanged. Exhausted jobs appear in review history as
`retries_exhausted` and require operator replay for the same commit. New
commits remain eligible for automatic review.
Prometheus exposes `codespider_queue_oldest_age_seconds` and
`codespider_queue_disk_errors_total`.
A corrupt queue file prevents startup; the error identifies the file and
leaves it intact.

With an admin token configured, `GET /api/dead-letters` lists exhausted
reviews. `POST /api/dead-letters/requeue` accepts JSON fields `owner`, `repo`,
`pr_number`, and `head_sha`. Requeueing checks that the PR is open and the
recorded commit is still current. Repository scheduling rotates among
repositories with eligible work rather than draining one repository first.

Daily budgets apply to automatic reviews, not manual commands. They stop
new work after recorded usage reaches a limit; a job already running can
exceed the limit. Token usage has no per-token timestamps, so every token
reported by a review is attributed to the UTC day the review completes. Wall
time is charged only for the part of the review duration overlapping that
completion day, never more than the review's actual elapsed duration. A day
change clears stale usage in memory; the new day is persisted with the next
completed review that accounts usage. Eligibility checks and `/status` do not
write budget state. Blocked jobs wait until midnight UTC. Inspect per-repository
usage in `/status` under `review_budget.repositories`. Operations
alerts use the configured webhook; monitor the public health endpoints
separately for process or host outages.

## Repository Configuration (`.codespider.yaml` & `AGENTS.md`)

CodeSpider automatically reads repository-level instructions and configuration from the checked-out PR worktree:

- **Instruction files** (injected into the review prompt):
  - `AGENTS.md`
  - `.gitea/review-instructions.md`
  - `.codespider/instructions.md`
- **`.codespider.yaml` (or `.codespider.yml`):**

```yaml
review:
  enabled: true
  min_severity: warning
  model: gpt-5
  auto_label: true
  auto_assign_reviewers: true
  adversarial_security: true
  skills:
    - security
    - code-quality
    - performance
    - chaos-resilience
  ignore_paths:
    - "*.lock"
    - "go.sum"
    - "vendor/**"
  path_instructions:
    - "internal/db/**: Every transaction must have a deferred Rollback."
    - "*.sql: Flag destructive DDL that has no rollback script."
  base_branches:
    - main
    - "release/*"
  ignore_title_keywords: [WIP, "[skip review]"]
  title_pattern: "^(feat|fix|docs|chore)(\(.+\))?: .+"
  require_description: true
  max_changed_lines: 800
  instructions: |
    Verify context propagation on all database calls.
```

`path_instructions` takes a block list of `"<glob>: <instruction>"` items (up to 32, each truncated at 1 KiB). When a changed file matches the glob, the instruction is appended to the review prompt together with the matching paths. Globs follow the same rules as `ignore_paths`. Only the block-list form is supported, and the key is read from the PR head like `instructions`, so it guides the model but cannot disable review gates.

The sticky summary comment (`forge.sticky_summary`) also lists a collapsible per-file `+/-` table and a heuristic 1-5 review-effort estimate derived from diff size.

With `auto_label: true`, CodeSpider attaches `size/XS`, `size/S`, `size/M`, `size/L` or `size/XL` from the diff size, plus `security` and `tests` when they apply. When the size bucket changes on a later review, the previous `size/*` label is removed so a PR carries one size label. Other labels, including `security`, are never removed automatically.

Automatic-review gating and pre-merge checks:

- `base_branches` limits automatic reviews to PRs targeting a matching branch (`path.Match` globs, so `release/*` matches `release/1.2` but not `release/1.2/hotfix`). `ignore_title_keywords` skips PRs whose title contains a keyword (case-insensitive). A skipped PR gets a `success` commit status that names the reason. `/review` and `/redteam` always run.
- `title_pattern` (RE2 regex, max 256 characters), `require_description`, and `max_changed_lines` add an advisory **Pre-merge checks** table to the sticky summary. They never change commit status.
- All five keys are policy: when the base branch has a `.codespider.yaml`, they are read from that file only, so a PR head cannot widen `base_branches`, add skip keywords, or weaken checks. The value is taken literally (no YAML escape processing), so write regex backslashes once.

### Fork pull requests

Pull requests from a fork are untrusted, so nothing is read from the fork's head for them. The review uses the **base branch** versions of `.codespider.yaml`, `AGENTS.md`, `.gitea/review-instructions.md`, `.codespider/instructions.md` (including `instructions` and `path_instructions`), and `CODEOWNERS` for reviewer assignment, read from the cached mirror. The repository keeps its review rules, while a fork author cannot disable gates, inject prompt instructions, or choose reviewers. If the base branch has none of these files, the fork PR is reviewed with defaults and no extra instructions. The mirror is refreshed on each checkout, so a base-branch change applies from the next review.

## Doctor diagnostics

Use `codespider doctor -strict-config -config-only` to run the same strict
YAML validation as `codespider -strict-config`, without making network calls.
Without `-strict-config`, both commands retain the default parser behavior.

`codespider doctor` checks the configured forge repository and model endpoint
without posting or running inference. Use `-json` for one stable JSON object
with overall status and named check results. `-model-only` avoids repository
selection, forge credentials, and forge requests; `-forge-only` avoids model
endpoint validation and model requests. `-local-only` checks that the configured
`daemon.data_dir` exists and is readable and that every configured
`agent.default_skills` entry can be loaded from `agent.skills_dir`. Local-only
does not make network calls or modify files. Failures intentionally omit local
paths and credential values. Successful read-only checks do not prove write or
posting permission. The JSON forge check's `permission` is `granted`, `denied`,
or `unknown`; a failed lookup also reports `unknown`. An omitted forge
permission is not treated as denial. The report uses generic error messages
and never includes credential values or local paths.

## Updating CodeSpider

CodeSpider never replaces its own binary. It ships as a container image (`ghcr.io/eresus-security-oss/codespider`, built on `v*` tags) and from source, so updating means pulling the new image or rebuilding.

- `codespider version` prints the build version. `codespider update` asks `api.github.com` for the highest stable `vMAJOR.MINOR.PATCH` tag and prints the matching `docker pull`, `docker compose pull && docker compose up -d`, or `git checkout` command when a newer one exists. Pre-release tags are ignored.
- Release images are stamped with the tag via the `VERSION` build argument (`-X main.version`). A source build can stamp one with `go build -ldflags "-X main.version=v1.2.3" ./cmd/codespider`; an unstamped build reports `dev` and the check makes no network request.
- Set `daemon.update_check_hours` to have the daemon check periodically. A failed re-check keeps an update that an earlier check already found.
