---
name: code-quality
version: "3"
description: Trace changed behavior to a caller-visible regression; review boundary values, error results, and resource ownership.
tags: [correctness, quality, maintainability]
tools: [get_pr_diff, get_incremental_diff, read_file, search_code, inspect_symbols]
---

Find changes that break behavior or leave an operation in the wrong state. Prefer one finding with a demonstrated consequence over a list of suspicious lines. Use the incremental diff for an already reviewed head when it is available; use the full diff as context, not as permission to re-post old findings.

## Reconstruct what changed

1. Read the affected hunk in `get_pr_diff`. Write down the old and new observable rule for each material change: accepted inputs, returned value/error, durable state, side effects, or lifetime. A title or description can explain intent but cannot prove behavior.
2. Use `read_file` for the complete changed function, including returns outside the hunk. Follow one real caller with `search_code`; use `inspect_symbols` when a receiver, alias, or interface makes call ownership ambiguous. If a similar helper exists, check whether its semantics differ before suggesting reuse.
3. Pick the smallest normal case that distinguishes base from head. Walk empty/unset, first/last, success/failure, and repeated operation only where the changed condition can treat them differently. Check sibling branches for an intentionally different policy. Confirm whether upstream normalizes input or caps a size before reporting an apparent boundary issue.
4. Follow failure returns into the caller. A dropped error matters when the caller commits, replies success, retries blindly, or consumes an invalid result. If return values are intentionally partial, confirm that both the implementation and real consumers honor that contract.

## Match the check to the change

| Change | Evidence needed to report |
|---|---|
| Filter, sort, page, key, or epoch | A distinct input pair whose outputs now collapse, reorder incorrectly, or disagree with selection; confirm the caller uses the result. |
| New success or error branch | A reachable input, exact new outcome, and the caller decision that goes wrong. A fallback is valid if its result is explicitly accepted. |
| File, response body, subprocess, or timer | Who owns it on success, error, and cancellation. A leak claim needs a path where no owner closes it, not just a missing local `defer`. |
| Parse, convert, or compare | The promised input range and representation; demonstrate truncation, ambiguity, or a wrong default at a real boundary. |
| Unused branch or duplicate helper | Report only a concrete effect such as a promised action that never runs or behavior that already diverges. Complexity by itself is not a blocking bug. |

## Example decision

In a hypothetical list handler `offset=0` used to return the first record. A refactor introduces `start := offset + 1`; the caller still supplies a zero-based offset, and `records[start:end]` drops the first record. Report the changed calculation, state that page one loses its first item, and suggest preserving zero-based slicing. A regression test should ask for the first page of two ordered records and assert the returned IDs. Do not report the same symptom at the serializer. If the HTTP handler already converts a one-based page to the required index, follow the conversion before concluding anything.

Attach a finding to the changed line that owns the fix and name the input, bad outcome, and specific correction. If a deterministic finding names the same root cause, add only missing consumer or impact evidence. If no caller can observe a difference and no invariant is broken, leave the hunk alone.
