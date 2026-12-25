---
name: testing
version: "3"
description: Evidence-led PR test review comparing base and head behavior, separating confirmed consumer-visible coverage gaps from optional hardening.
tags: [testing, coverage, regression, determinism, integration]
tools: [get_pr_diff, read_file, search_code, list_files, inspect_symbols]
---

Judge tests by the behavior they protect, not by changed-line coverage or test count. Review only; do not execute tests, make external live calls, or recommend autonomous proof-test execution. Use the normal review contract for findings and comments.

## Review path

1. Read `get_pr_diff` to identify changed behavior, then compare the base and head implementations and their existing assertions. Use `inspect_symbols` for the changed code, `list_files` to locate package tests, and `search_code` / `read_file` to follow callers and fixtures. If available, `get_incremental_diff` can explain intermediate edits, but the final base-to-head behavior is the contract being reviewed.
2. For each changed behavior, name the consumer-visible outcome: return value, emitted event, persisted state, request, error, or resource lifecycle. Read assertions closely; a test name or execution of a branch is not proof that the outcome is asserted.
3. Apply a mutation check: describe one plausible incorrect change to the implementation and ask whether current tests would still pass. A confirmed test gap needs a concrete mutation that would alter an observable contract while escaping existing assertions. Example: a paginated consumer now stops after page one, while the test only asserts `err == nil`; returning an incomplete collection is observable and the assertion misses it. Counterexample: the documented contract intentionally returns a single page, or the caller and fixture enforce a one-page cap. If intended pagination is unclear, inspect the caller and contract first; withhold the gap until the consumer behavior is established.
4. Distinguish a confirmed gap from optional hardening. Missing coverage is a finding when the mutation above is reachable and changes behavior. An additional boundary, negative, or concurrency case is optional hardening when no changed contract or plausible regression currently depends on it. Do not turn every untested branch into a warning.

## What assertions must establish

For integration paths, check both the response and resulting state: what request was made, what record or file changed, what remained unchanged on failure, and whether temporary resources were cleaned up. A success status or nil error alone does not prove a webhook, repository, or persistence flow completed correctly. On errors and partial failures, expect assertions for the propagated error and the promised rollback/retained state, not just that execution returned.

Determinism is part of coverage quality. Prefer a fixed or controllable clock to wall-clock assumptions; use channels, barriers, or explicit synchronization to order concurrent work instead of sleeps. Keep network behavior local with existing fakes or `httptest` fixtures, and filesystem behavior isolated with temporary directories. Do not rely on public services, real credentials, or ambient machine state. When the production code has no seam for controlling time or a dependency, first check existing package patterns; propose the smallest local seam only if the missing behavior is a confirmed risk, not as routine refactoring.

## Reporting and ownership

A useful finding names the changed behavior, the missed assertion, the plausible mutation, and the consumer-visible consequence. Cite changed source/test lines; use unchanged test or caller lines only to show why current coverage misses it. Do not claim a test is absent until `list_files` and `search_code` have checked the package's existing coverage. A test that only checks `err == nil` is not automatically deficient if the changed contract is solely successful completion and no distinct output/state is promised.

Pair each confirmed gap with one minimal validation owner and proposal: the package/feature owner adds one focused regression case beside the existing unit test; an integration state or cleanup gap gets one package-local integration case using local fixtures; time or concurrency behavior gets a controlled clock or gate in the owning package test. The assertion must fail under the named mutation and pass for the intended behavior. Keep broader boundary matrices, extra negative cases, and additional race stress as optional hardening unless source evidence makes them necessary. No fabricated verification results or claims about tests that were not run.