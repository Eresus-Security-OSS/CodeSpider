---
title: Review playbooks must earn their prompt space
author: Ibrahmsql
date: 2026-12-25
branch: feat/review-skill-playbooks
id: l-e50d576e
scope: repo
status: active
src: agent
touches:
  - docs/configuration.md
  - internal/agent/agent.go
  - internal/gitea/webhook.go
  - internal/skills/skills.go
  - internal/skills/skills_test.go
  - internal/worker/worker.go
  - internal/worker/worker_test.go
  - skills/api-contracts/SKILL.md
  - skills/chaos-resilience/SKILL.md
  - skills/code-quality/SKILL.md
---

## Decided
- A bundled review skill should tell the reviewer what evidence changes the decision, when to withhold a finding, and what a focused regression assertion looks like. The earlier keyword checklists attracted warnings without establishing that the changed setting was deployed or the suspected path was reachable.
- Do not copy the whole catalog into every model prompt. Keep general playbooks configured by name, and add domain playbooks only when their file patterns match the filtered diff. Verify routing at the worker-to-model request boundary, not only at the matcher.

## In the code
- `skills/*/SKILL.md` holds prompt-sized playbooks, `internal/skills/skills.go` handles component-aware coverage, and `internal/worker/worker_test.go` captures the actual model request without using an external provider.
