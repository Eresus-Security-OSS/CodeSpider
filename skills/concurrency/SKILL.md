---
name: concurrency
version: "3"
description: Review within-process ownership, ordering, cancellation, aliasing, and generation-safe state transitions.
tags: [concurrency, ownership, cancellation, ordering, state-safety]
tools: [get_pr_diff, inspect_symbols, read_file, search_code, list_files]
---

Review changed code for reachable in-process interleavings that break a stated state invariant. The presence or absence of a mutex is not itself a finding. Keep this skill to goroutines, callbacks, shared values, channels, cancellation, and superseded work in one process. Cross-boundary deadlines, retries, persisted recovery, and service shutdown belong to `chaos-resilience`; do not duplicate them here.

## Investigation route

1. Start with `get_pr_diff`. Use `inspect_symbols` on changed functions and their callers, then `read_file` and `search_code` to trace every read, write, alias, launch, and completion path. Use `list_files` only to locate relevant tests. Establish whether two operations can overlap in a real call path.
2. Name the invariant and its owner before judging synchronization: which goroutine owns mutable state, what publishes it, and what event makes an update visible? Follow references returned from a lock or channel; a protected map does not protect a slice or pointer that escapes it.
3. Trace success, error, cancellation, and supersession in order. Cancellation is a request to stop, not proof that work has stopped. Check whether a late result can publish, delete, or replace state belonging to a newer operation. For generations, confirm the completion compares its captured ID with the currently stored ID.
4. Classify only the demonstrated consequence. Use the main review contract's severity and evidence rules; do not create a second verdict scale or report hypothetical races.

## Checks and narrow validation proposals

- **Ownership and aliases:** Is there a concurrent conflicting access to mutable state, or is it immutable, copied at a justified boundary, or otherwise exclusively owned? Propose a focused test in the package that owns the state, with coordinated concurrent access and an assertion on the invariant; do not demand copying every return value.
- **Ordering, cancellation, and supersession:** Identify the linearization point: when is a job current, complete, or canceled? A stale completion must not overwrite newer state. Propose a deterministic package test using channels or another explicit gate to force the relevant order; never use sleeps to hope for an interleaving.
- **Locks, channels, and waits:** Check actual lock-order cycles, unlock paths, blocked sends/receives, and whether a wait can depend on work blocked by the same lock. `defer` is appropriate when it makes a particular unlock path correct, not a blanket rule. Do not require every channel to be closed, every value copied, or all access synchronized when ownership already excludes concurrency. Propose one bounded test of the concrete blocked or cyclic path, owned by the component that controls it.

## Worked schedule

Goroutine A registers `key` with generation 12 and pauses before completion cleanup. Goroutine B registers generation 13 and is still running. A resumes and unconditionally deletes `key`. The invariant is: **only the current generation may clear its entry**. A's cleanup erased B's live entry, so this is reportable if the changed call path can overlap. The smallest regression test belongs beside the registry: gate A before cleanup, let B install generation 13, release A, then assert generation 13 remains. Use channel handshakes; no sleeps. A cleanup guarded by `current.generation == mine` is a counterexample to this finding when all accesses use the same synchronization.

Withhold when caller tracing shows the operations cannot overlap, the shared value is immutable for its full lifetime, or a generation check already protects the state. If an alias escapes but its consumers or lifetime are not visible, state that missing context and inspect callers before claiming corruption. Do not infer an issue solely from a missing `defer`, `close`, copy, or mutex.