---
name: chaos-resilience
version: "3"
description: Trace cross-boundary timeout, retry, durability, reconciliation, and shutdown failure semantics.
tags: [resilience, timeout, retry, durability, idempotency, shutdown]
tools: [get_pr_diff, inspect_symbols, read_file, search_code, list_files]
---

Review changed boundary paths for a concrete operation that can be lost, duplicated, left unrecoverable, or hold service capacity past its intended lifetime. Boundaries include HTTP/RPC, forge APIs, queues, databases, subprocesses, and durable files. Within-process aliasing and lock correctness belong to `concurrency`; do not repeat that checklist here.

## Investigation route

1. Use `get_pr_diff` to locate boundary calls, persistence, transaction, queue/ack, and lifecycle changes. Use `inspect_symbols`, `read_file`, and `search_code` to trace caller deadlines, result handling, state transitions, retries, startup reconciliation, and shutdown. `list_files` can locate the owning store or adapter tests.
2. Mark the operation's checkpoints from code, not assumptions: request sent, remote side effect accepted, local handoff persisted, acknowledgment observed, and completion recorded. Identify which checkpoint survives a process restart and what the next attempt uses as identity.
3. Review the matrix below. Report only a reachable failure window with evidence in the changed path and a concrete effect under the repository's stated behavior. If an external service contract is not visible, record the missing contract and withhold claims that depend on it.

| Failure window | Checkpoint evidence to inspect | Report when / minimal validation owner |
| --- | --- | --- |
| Dependency stalls or times out | Where the deadline originates, whether it reaches the client/subprocess, and how cancellation/error returns to the worker | Report only if the call can exceed a stated bound or strand capacity with no other bound. A daemon scheduler may legitimately use a service-owned root context if shutdown cancels it and its work has an explicit lifetime. Validate propagation in the owning client/worker test with a controllable slow fake. |
| Timeout after remote acknowledgment | Whether the server may have committed before the response was lost; what the retry or read-after-timeout path checks | A timeout does not prove the operation failed. Report duplicate or lost effects only when code shows retries without a stable idempotency key or reconciliation and the provider contract permits the ambiguity. The boundary adapter test owns a fake-server case that accepts the first request, drops its response, then checks deduplication or reconciliation. |
| Handoff, retry, or newer revision | Ordering of durable enqueue/mark-pending/acknowledge steps; retry identity such as epoch plus PR head SHA; stale-result publication check | Report a concrete gap where work can disappear or an old attempt can publish after a newer head. A retry must retain the intended epoch/SHA identity and deduplicate the same logical operation. Validate in the worker/queue integration test by failing between checkpoints and delivering the same event twice. |
| Disk or transaction failure | Write/rename or transaction commit boundary, rollback/error handling, and the state loaded after restart | Report only if a partial write or failed commit violates the promised recoverability invariant; do not require a particular atomic-write recipe without evidence it is needed. The state-store test owns one injected write/commit failure followed by reopen and invariant checks. |
| Shutdown during work | Stop-admission, service-root cancellation, in-flight completion or persistence, and restart reconciliation checkpoints | Report when accepted work is silently abandoned or shutdown cannot make progress within the documented lifecycle. Validate in the service lifecycle test with a gated in-flight operation and an asserted persisted/reconciled outcome. Telemetry should expose attempts, checkpoint outcomes, reconciliation, and shutdown drain, but metrics do not repair a correctness gap. |

## Worked case and counterexample

A webhook handler posts a comment, receives a timeout, and retries the same logical event. The first POST may already have succeeded; if the retry creates a second comment and there is no key or lookup before posting, the duplicate is a concrete finding. A provider adapter that sends a stable idempotency key, or reconciles the comment before retry, is a counterexample. If provider duplicate semantics cannot be established from the adapter or repository contract, mark that uncertainty and withhold the duplicate claim rather than treating every timeout as failure.

Keep proposed fixes local to the owner of the broken checkpoint: adapter for remote ambiguity, worker/queue for handoff identity, store for recovery, and service lifecycle for drain. Do not recommend autonomous proof execution or security reproduction; the parent review owns validation and comment submission.