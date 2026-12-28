
<div align="center">

  <img src="assets/codespider-banner.png" alt="CodeSpider" width="720" />

  <h3>Self-hosted. Agentic. Always reviewing.</h3>

  <p>
    An autonomous, 24/7 pull request reviewer for Gitea, Forgejo, and GitHub.<br />
    Built with Go. Powered by your preferred LLM.
  </p>

  [![Go](https://img.shields.io/badge/Made%20with-Go-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
  [![Gitea](https://img.shields.io/badge/Integration-Gitea-609926?style=flat-square&logo=gitea&logoColor=white)](https://gitea.com/)
  [![Docker](https://img.shields.io/badge/Deployment-Docker-2496ED?style=flat-square&logo=docker&logoColor=white)](https://www.docker.com/)
  [![License](https://img.shields.io/badge/License-Apache%202.0-EF233C?style=flat-square)](LICENSE)
  [![Self Hosted](https://img.shields.io/badge/Self--Hosted-111217?style=flat-square)](#quick-start)

  [Getting Started](#quick-start) ·
  [Features](#features) ·
  [Architecture](docs/architecture.md) ·
  [Configuration](docs/configuration.md)

</div>

---

## What is CodeSpider?

CodeSpider is a lightweight, self-hostable daemon that brings
continuous, agentic code review to your Gitea, Forgejo, or GitHub repositories.
Select the forge in `forge.provider`; the same isolated review worker handles
webhooks, reconciliation, comments, statuses, and collaborator checks.

Unlike simple diff-based reviewers, CodeSpider explores the
surrounding codebase, follows repository-specific instructions,
and investigates changes before posting actionable feedback.

Run it on your own infrastructure, connect your preferred LLM,
and let it review pull requests around the clock.

## Why CodeSpider?

- **Agentic by design** — Explores the codebase beyond the diff.
- **Self-hosted** — Run on infrastructure you control.
- **Model agnostic** — Bring your own OpenAI-compatible LLM.
- **Repository aware** — Respects project-specific instructions.
- **Always available** — Event-driven reviews, 24/7.
- **Lightweight** — Built with Go and distributed as a container
  or standalone executable.

## How It Works

```mermaid
flowchart TD
    A[Configured Forge Pull Request] --> B[Webhook Receiver]
    B --> C[Event Validation and Filtering]
    C --> D[Isolated Git Worktree]
    D --> E[CodeSpider Agent]
    F[Repository Instructions] --> E
    G[Review Skills] --> E
    H[LLM Endpoint] <--> E
    E <--> I[Code Exploration Tools]
    E --> J[Inline Comments]
    E --> K[Review Summary]
    E --> L[Commit Status]
```

## Features

| Feature | Description |
| :--- | :--- |
| **Continuous Reviews** | Automatically reviews new and updated pull requests, with periodic reconciliation for missed webhooks. |
| **Deterministic Code Intel** | Go AST/`go/types` indexing, API contract diffing, import-cycle & fitness checks, SQL migration/rollback, and IaC/dependency analysis. |
| **Cross-Repo Blast Radius** | Searches permitted bare mirrors (`search_org_repos`) with fork isolation and owner/repo allowlists. |
| **Evidence State Machine** | Replaces vague labels with explicit states (`statically_supported`, `model_corroborated`, `differentially_reproduced`, `inconclusive`, `refuted`). |
| **Git Forensics & Secret Hunt** | Inspects `git log -L` for prior bugfix/security regressions and scans intermediate commits for deleted-before-HEAD secrets. |
| **Capability Security & Audit** | Fail-closed tool permissions, base-branch trusted `.codespider.yaml`, origin-pinned git auth, container-only PoC sandbox, and `audit.jsonl`. |
| **Review Memory & SARIF** | Authorized feedback suppression, incident-aware context, policy simulation, and SARIF 2.1.0 export (`--sarif`). See the [export contract](docs/sarif-export.md) for report contents and output behavior. |
| **Interactive Commands** | Mention `@codespider` with `/review`, `/redteam`, `/summary`, `/ci`, `/fix`, `/pause`, `/resume`, `/resolve`, `/help`, or ask questions in PR/inline threads. |
| **Observability, CLI & Bench** | `codespider review`, `codespider bench`, `codespider healthcheck`, `codespider version`, `codespider update` (release check, opt-in daemon check), SSE `/events`, Dry-Run Playground, Prometheus `/metrics`, and `SIGHUP` reload. |

### Forge provider support

Gitea and compatible Forgejo remain the default. GitHub.com and GitHub
Enterprise Server are supported through the GitHub REST provider. Configure a
GitHub token and webhook secret, then subscribe to `pull_request`,
`issue_comment`, and `pull_request_review_comment` events. See the [GitHub setup
guide](docs/github-provider.md) for required settings and webhook setup.

## Review Skills

CodeSpider ships with built-in review skills that guide the
agent's investigation.

| Skill | Focus |
| :--- | :--- |
| [Security](skills/security/SKILL.md) | Security vulnerabilities and unsafe implementation patterns. |
| [Code Quality](skills/code-quality/SKILL.md) | Maintainability, correctness, and implementation quality. |
| [Testing](skills/testing/SKILL.md) | Test coverage, missing test cases, and regression risks. |
| [Performance](skills/performance/SKILL.md) | N+1 I/O, unbounded memory growth, hot-path allocations, and lock contention. |
| [Concurrency](skills/concurrency/SKILL.md) | Data races, goroutine leaks, deadlocks, and state safety. |
| [Chaos Resilience](skills/chaos-resilience/SKILL.md) | Failure-mode tracing, timeout propagation, lock contention across I/O, and idempotency. |

Skills can be combined with repository-specific instructions:

```text
AGENTS.md
.gitea/review-instructions.md
.codespider/instructions.md
.codespider.yaml
```

## LLM Compatibility

CodeSpider works with OpenAI-compatible endpoints that support
tool calling.

| Provider | Supported |
| :--- | :---: |
| OpenAI | Yes |
| OpenRouter | Yes |
| [Infistar](docs/infistar.md) | Native (`llm.provider: infistar`); use a Chat Completions model with tools |
| vLLM | Yes |
| LiteLLM | Yes |
| Custom OpenAI-compatible endpoint | Yes |

Use a hosted provider or deploy a model on your own infrastructure.

For Infistar, run `codespider providers infistar` for setup and
`codespider providers infistar models` to list models available to your key.
[Create an Infistar account (referral link)](https://www.infistar.cc/register?aff=IBRAHIMERESUSSEC&ref_source=link).

## Quick Start

### Try a pull request offline

```bash
go run ./cmd/codespider example
```

The example explains the Go API change and prints the actual analyzer finding.
Pass `-diff` to also see the unified patch (`-` removed lines, `+` added lines).
No forge account, model, daemon configuration, or network is needed.

### Review your own local commits

```bash
codespider review-local --base main
```

Run from a local Git repository with `main` available. This compares committed
`HEAD` with its merge base against `main`; staged and unstaged edits are not
included. The review uses static analysis without running repository code,
starting a model, or contacting a forge.

### Check your configuration

```bash
go run ./cmd/codespider doctor -f codespider.yaml -repo owner/repo
go run ./cmd/codespider doctor -f codespider.yaml -config-only
```

`doctor` checks configuration, repository metadata, and the configured model
IDs via `GET /models`. It does not run inference or post reviews. Webhook
delivery and review-write permissions are not verified.

### Docker Compose

The recommended deployment method for production.

```bash
cp codespider.example.yaml codespider.yaml

# Configure your selected forge, webhook secret,
# and preferred LLM endpoint.

docker compose up -d
```

The production configuration uses:

```text
ghcr.io/eresus-security-oss/codespider:latest
```

The container uses a Distroless Debian 13 runtime.

### Build from Source

```bash
cp codespider.example.yaml codespider.yaml

go build -o codespider ./cmd/codespider

./codespider -f codespider.yaml
```

Alternatively, specify the configuration path using:

```bash
export CODESPIDER_CONFIG_PATH=/path/to/codespider.yaml

./codespider
```

### Local Development

```bash
DOCKER_BUILDKIT=1 docker compose \
  -f docker-compose.dev.yaml up -d --build
```

## Operate a review deployment

Open `/dashboard` and select **Reviews & Evidence** to filter review history
by repository or status. Each entry identifies the PR and commit; the
stage and reason distinguish a skipped draft, a full queue, a superseded
review, and a failure during review or publication.

To evaluate before posting, configure an admin token and select **Silent
Pilot**. Start a seven-day pilot for `owner/repo`, then open or update PRs as
usual. Automatic reviews collected during the pilot run static analysis
without inference and without publishing comments or commit statuses.
Load the report and rate candidate findings **Useful** or **Noise**.
Already collected commits do not publish retroactively when the pilot ends.
Failed attempts can retry on a later webhook or reconciliation after a
one-minute cooldown, up to three attempts per commit while the pilot is active.
Commits whose PR head moved are not retried.
Manual review commands and reviews already in flight when the pilot starts
are not switched into pilot mode.

## HTTP Endpoints

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| POST | `/webhook` | Receives events for the configured forge (Gitea/Forgejo or GitHub). |
| GET | `/healthz` | Process health. |
| GET | `/readyz` | Service readiness. |
| GET | `/status` | Service status and metrics JSON. |
| GET | `/metrics` | Prometheus metrics exposition. |
| GET | `/events` | Real-time SSE agent activity stream. |
| GET | `/events?pr_key=owner%2Frepo%23123` | Real-time SSE stream filtered to an exact PR key; omitting `pr_key` streams all PRs. Add `once=1` for a finite replay snapshot. |
| POST | `/api/dry-run` | Run a dry-run PR review without mutating the configured forge. |
| GET | `/` | Live web dashboard and Dry-Run Playground (`/dashboard`). |

Webhook requests are authenticated using HMAC-SHA256. GitHub requests use
`X-Hub-Signature-256`; Gitea/Forgejo requests use `X-Gitea-Signature`.

## Security & Guardrails

CodeSpider includes safeguards for continuous operation:

- HMAC-SHA256 webhook verification.
- Isolated Git worktrees.
- Reviewed commit SHA deduplication.
- Cancellation of superseded reviews.
- Agent step and token budgets.
- Duplicate tool-call limits.
- Bot reply loop protection.
- Path traversal and `.git/` access protection
  for write operations.
- Explicit opt-in for agent write access.

Write operations are available only when explicitly enabled:

```text
AGENT_ENABLE_WRITE=true
```

When enabled, the agent can use:

- `write_file`
- `edit_file`
- `commit_and_push`

## Agent Tools

| Tool | Purpose |
| :--- | :--- |
| `get_pr_diff` | Inspect line-annotated pull request changes. |
| `get_incremental_diff` | Inspect changes since the last reviewed commit. |
| `search_org_repos` | Search across other cached organization repository mirrors. |
| `git_forensics` | Inspect commit history (`git log -L`) for prior fix/security regressions. |
| `inspect_go_symbols` | Parse Go AST symbols and line ranges. |
| `get_ci_status` | Fetch combined CI / commit status checks for the PR. |
| `read_file` | Read surrounding source code. |
| `search_code` | Search the checked-out codebase. |
| `list_files` | List repository files in the PR worktree. |
| `list_pr_comments` | Retrieve existing review discussions. |
| `list_pr_reviews` | Retrieve formal PR reviews. |
| `run_proof_test` | Run isolated `go test -race` proof-of-bug tests (opt-in). |
| `write_file` | Write files in opt-in write mode. |
| `edit_file` | Edit files in opt-in write mode. |
| `commit_and_push` | Commit and push changes in opt-in write mode. |

## Documentation

- [Architecture](docs/architecture.md)
- [Gitea Setup Guide](docs/gitea-setup.md)
- [GitHub Setup Guide](docs/github-provider.md)
- [Configuration Reference](docs/configuration.md)
- [Review History API](docs/review-history-api.md)
- [Infistar setup (English)](docs/infistar.md) · [Infistar kurulumu (Türkçe)](docs/infistar.tr.md)

## Development

```bash
go build ./...
go vet ./...
go test -v ./...
```

## Contributing

Contributions, bug reports, feature requests, and new review
skills are welcome.

Please review [AGENTS.md](AGENTS.md) before making changes.

## Sponsors & Partners

<div align="center">
  <p><strong>Infistar</strong> is an official sponsor of CodeSpider.</p>
  <a href="https://www.infistar.cc/register?aff=IBRAHIMERESUSSEC&amp;ref_source=link">
    <img src="assets/sponsors/infistar.png" alt="Sign up for Infistar, an official CodeSpider sponsor" width="720" />
  </a>
  <p>Affiliate disclosure: This is an affiliate link. CodeSpider may receive compensation if you sign up through it.</p>
</div>

## License

CodeSpider is licensed under the
[Apache License 2.0](LICENSE).

The CodeSpider mascot is inspired by the Go Gopher,
originally designed by Renée French and licensed under
Creative Commons Attribution 3.0.

---

<div align="center">

  <b>An Eresus Security OSS Project</b>

  <br /><br />

  <a href="https://eresussec.com">Website</a> ·
  <a href="https://github.com/Eresus-Security-OSS">GitHub</a>

  <br /><br />

  Your code. Under continuous review.

</div>
