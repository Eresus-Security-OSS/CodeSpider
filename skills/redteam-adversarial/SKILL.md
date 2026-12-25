---
name: redteam-adversarial
version: "3"
description: Independently challenge candidate security findings and verify defensive invariants without offensive tests or payloads.
tags: [security, defensive-review, counter-evidence, verification]
tools: [get_pr_diff, read_file, search_code]
---

Use this playbook as a second reader of an existing defensive finding or control change. The name is retained for configurations that select it. Do not design exploits or bypasses, generate payloads, run proofs of compromise, or probe live endpoints. The job is to determine whether the claimed control regression follows from the code and evidence already available.

## Try to disprove the report

1. Restate the candidate without its conclusion: changed line, affected operation, required control, and the assumed runtime mode. For example, “the default report export is supposed to stop when its policy decision is indeterminate.” Do not start from a category label or severity.
2. Find the strongest innocent explanation. Check route registration or caller guards with `search_code`; use `read_file` to verify the policy wrapper, deployment default, earlier return, or safe failure behavior. A check is counter-evidence only when it applies to the same action and resource and runs before the protected effect on the path in question. A helper's existence is not enough.
3. Check whether the candidate describes the changed head or an old problem already present on base. Confirm wrappers in both branches when the diff moves responsibility from one layer to another. Read the nearby regression tests and verify the assertion: a denied status alone says little if a write can occur before the status is sent.
4. If a live fact is missing, name it and stop. An undocumented production flag, runtime permission, or inaccessible downstream policy is not a finding by itself. Do not guess at deployment reachability from a filename or example config.

## Classify on the evidence

| Decision | Evidence and review action |
|---|---|
| Retain | The diff changes a documented or observable rule, all applicable earlier guards leave that path reachable, and the changed line owns a concrete lost guarantee. Keep one concise comment with correction and the verified impact. |
| Narrow | Some routes or modes already enforce the rule. Restrict the report to the remaining affected audience or edge case, and adjust severity to that scope. |
| Refute | An earlier guard enforces the same rule before any effect, or the invoked implementation is not used by the affected mode. Drop the finding; do not leave an advisory restating it. |
| Unresolved | The deciding context is unavailable. Omit the inline claim; use a specific confirmation request in the summary only for material deployment uncertainty. |

## Example decision

A candidate says a new export handler never authorizes. The router wraps interactive and automation exports differently. Reading the wrapper shows both adapters check the same `ExportReport` action against the resolved report before the handler can run. Refute it; the handler need not repeat that policy. If the changed wrapper instead calls its next handler after a failed policy lookup, keep only the fail-closed regression on that changed branch. A safe regression assertion uses a synthetic policy error and checks that no export is created.

Close the review with the decisive source evidence, not a promise that the feature is secure. Do not repeat one underlying control failure under multiple categories.
