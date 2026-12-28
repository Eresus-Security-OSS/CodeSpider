# Integration and provider audit

CodeSpider keeps forge selection (`forge.provider`) separate from model selection (`llm.provider`). The daemon and `review` CLI construct the same native client; both use the shared Chat Completions transport and the existing review agent and tool registry. `doctor` and `providers infistar check` verify model listing and configured IDs without inference. The Operations Console displays the selected Infistar provider and model using existing status plumbing.

## Provider system review

| Area | Finding and disposition |
| --- | --- |
| Transport | OpenAI, OpenRouter, vLLM, LiteLLM and local servers are configurations of the generic OpenAI-compatible client, not separate LLM implementations. Their default routing and retry contract are retained. |
| Address and auth | Native Infistar cannot inherit the default OpenAI endpoint, model or inline credential. The old Coneverse address is not allowed. Child-process inheritance of the newly introduced credential was removed. |
| Retry | The generic client retries selected `5xx`, `429` and ambiguous transport failures. Durable review retries can replay earlier successful turns for generic clients. Infistar retries only explicit `429` inside the same call; the worker will not replay a review after a native model call starts, even after a later timeout or forge error. An operator-triggered rerun or recovery after a process crash may still call the model again. |
| Model routing | A default model from a different provider would be wrong on Infistar. The daemon requires an exact ID; account discovery has no chat/tool capability schema. Optional primary-model parameters do not carry over to a different model ID. |
| Context | No conversation compactor or provider-independent tokenizer exists in this checkout. Each Chat Completions tool turn needs its prior messages; short, stable prefixes help automatic caching without rewriting model context. |
| Scope retained | Generic streaming, proactive quota enforcement across processes, generic network/error hardening, and exact per-model cost reconciliation would change other providers or require additional contracts. No such behavior is advertised for Infistar. |

## Acceptance

| Gate | Result | Evidence |
| --- | --- | --- |
| `native_provider_implemented` | PASS | Shared Chat Completions client, dedicated native policy and runtime wiring. |
| `provider_selection_working` | PASS | Real [CLI](provider-selection.png) and [Operations Console](model-selection.png). |
| `authentication_working` | PASS (offline) | Loopback Bearer contract, native invalid-key handling, official unauthenticated HTTP `401`. |
| `model_discovery_working` | PASS (offline) | Key-scoped list, exact IDs, regional config, five-minute TTL and shared refresh tests. |
| `streaming_working` | PASS (offline) | SSE content, cancellation, size bounds, incomplete frames and completion without waiting for EOF. |
| `tool_calling_working` | PASS (offline) | [Indexed multi-tool SSE fixture](tool-calling.png) and real tool dispatch in the agent fixture. |
| `agent_workflow_working` | PASS (offline) | [Two-turn review and token accounting](agent-workflow.png) with loopback TLS. |
| `token_tracking_working` | PASS (offline) | Reported and missing usage, derived agent totals, cache counters and timing samples. |
| `cache_optimization_verified` | PASS (offline) | Catalog cache, connection reuse and reported cache hit/miss semantics. No live cache benchmark. |
| `referral_integration_preserved` | PASS | Original artwork and disclosed link in README, docs and setup. |
| `security_checks_passed` | PASS (offline) | TLS and endpoint controls, credential leak tests, preserved tool policies and no automatic review replay after inference starts. |
| `regression_tests_passed` | PASS | Full race suite, Go build, vet and formatting on final sources. |
| `documentation_completed` | PASS | [English](../../docs/infistar.md) and [Turkish](../../docs/infistar.tr.md). |
| `partner_evidence_generated` | BLOCKED | Five genuine images and all reports are present. The live image is intentionally absent. |
| `live_api_verified` | BLOCKED | No usable API key. No authenticated request or live inference was run. |
| `production_ready` | BLOCKED | Account-scoped live acceptance has not been demonstrated. |

See the [contract](API_CONTRACT.md), [security report](SECURITY_REPORT.md), [performance report](PERFORMANCE_REPORT.md), and [partner handoff](PARTNER_HANDOFF.md).
