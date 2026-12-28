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
| `authentication_working` | PASS (live) | Authenticated catalog and inference succeeded; negative cases covered by fixtures and official unauthenticated `401`. |
| `model_discovery_working` | PASS (live) | The authenticated CLI listed 199 model IDs; regional config, TTL and shared refresh remain fixture-tested. |
| `streaming_working` | PASS (live) | DeepSeek V4.1 Flash streamed text; TTFT 2.661 s. Offline fixtures additionally cover truncation and cancellation. |
| `json_mode_working` | PASS (live, non-thinking) | Native CLI validated a JSON object from DeepSeek V4.1 Flash with an explicit non-thinking request. |
| `tool_calling_working` | PASS (live) | [DeepSeek called `get_pr_diff` and consumed its result](live-deepseek-validation.png). Indexed multi-tool assembly also passes offline. |
| `agent_workflow_working` | PASS (live staging) | A signed Gitea event queued a daemon run that streamed three Infistar responses and published a formal review and commit status. [Staging proof](STAGING_REPORT.md). |
| `token_tracking_working` | PASS (live and offline) | The accepted staging run recorded 13,832 tokens, matching the native provider counters. Fixtures cover incomplete usage and streaming counters. |
| `cache_optimization_verified` | PASS (live and offline) | The accepted staging run reported 10,752 cached input tokens; fixtures verify the model catalog TTL and connection reuse. No cache savings benchmark. |
| `referral_integration_preserved` | PASS | Original artwork and disclosed link in README, docs and setup. |
| `security_checks_passed` | PASS (scoped) | Offline TLS, destination and tool-permission checks; live staging confirmed signed delivery, no review on an incomplete stream and no exact credential leakage in checked outputs. |
| `regression_tests_passed` | PASS | Full race suite, Go build, vet and formatting on final sources. |
| `documentation_completed` | PASS | [English](../../docs/infistar.md) and [Turkish](../../docs/infistar.tr.md). |
| `partner_evidence_generated` | PASS | Nine captures and reports, including the [Gitea review](staging-gitea-review.png) and [delivery history](staging-webhook-delivery.png). Live and fixture captures are labeled separately. |
| `live_api_verified` | PASS | Authenticated discovery, live streaming, JSON object mode and a read-only tool round trip on DeepSeek V4.1 Flash. |
| `staging_webhook_and_publication` | PASS | Genuine Gitea PR #1, signed HTTP 202 delivery, bot review, summary and successful commit status on the tested head. |
| `production_ready` | BLOCKED | Disposable staging passed. Actual charges, account quotas and validation of the target deployment remain unverified. |

See the [contract](API_CONTRACT.md), [security report](SECURITY_REPORT.md), [performance report](PERFORMANCE_REPORT.md), and [partner handoff](PARTNER_HANDOFF.md).
