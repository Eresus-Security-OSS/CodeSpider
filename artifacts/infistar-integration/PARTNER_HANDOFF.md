# CodeSpider × Infistar partner handoff

CodeSpider integrates Infistar as a native AI provider for pull request review. Select `llm.provider: infistar`; the daemon and CLI use the same OpenAI-compatible Chat Completions client, with Infistar-specific credentials, model discovery, error handling and usage reporting. The integration does not change forge configuration or tool permissions.

- Repository: [Eresus-Security-OSS/CodeSpider](https://github.com/Eresus-Security-OSS/CodeSpider)
- Delivery branch: `feat/infistar-native` (local; not pushed or released)
- Setup: [English](../../docs/infistar.md) · [Türkçe](../../docs/infistar.tr.md)

## Models and features

There is no hard-coded model list. `codespider providers infistar models` lists exact IDs available to an authenticated key. Select a model whose route supports **Chat Completions and tool calling** in [Model Square](https://infistar.ai/pricing). Availability and optional capabilities vary by key group and route.

| Feature | CodeSpider behavior |
| --- | --- |
| Authentication and discovery | Bearer key from environment or a private secret file; official international and mainland China endpoints; five-minute in-process catalog cache; connection check does not generate tokens. |
| Inference and tools | Non-streaming chat and opt-in SSE. The review agent uses approved tools, handles multiple returned calls in order, and rejects incomplete responses. |
| Structured output and reasoning | JSON object mode and configured reasoning effort on supporting routes. JSON Schema and provider-specific reasoning replay are not advertised. |
| Usage and cost | Reported prompt, completion, total and cached tokens, timing and numeric rate-limit headers. Missing fields remain unknown; actual cost comes from Infistar Console → Usage Logs. |
| Rate and retry handling | Cancellable, bounded retries for an explicit HTTP 429 on the current turn, not ambiguous failures. No in-process job replay after native inference starts. |

## Evidence

Live captures show recorded output from authenticated Infistar calls and the signed staging webhook through publication on a real Gitea instance. Fixture captures are labeled separately.

| Capture | What it shows |
| --- | --- |
| [Provider selection](provider-selection.png) | The executable lists Infistar and the existing OpenAI-compatible option. |
| [Provider configuration](provider-configuration.png) | The executable displays both official regions, disclosed signup options, model commands and a successful local config check. |
| [Model selection](model-selection.png) | The real Operations Console shows a model ID selected from local fixture YAML. `fixture-review-chat` is not an Infistar catalog ID. |
| [Agent workflow](agent-workflow.png) | The real review loop uses the native client and tool registry for a two-turn fixture, with accounted token and cache values. |
| [Tool calling](tool-calling.png) | The native SSE contract test assembles indexed, fragmented tool calls. |
| [Live inference](live-inference.png) | Official international API. Authenticated discovery returned 199 IDs, and one `gpt-4.1-nano` request returned text with 14 total tokens. |
| [Live DeepSeek validation](live-deepseek-validation.png) | `deepseek-v4.1-flash` returned streamed text and a valid JSON object. A live two-turn tool test used CodeSpider's read-only registry and the model consumed its result. |
| [Staging PR and published review](staging-gitea-review.png) | Real Gitea PR #1, a CodeSpider review and inline comment, the model and verdict in the sticky summary, and a successful commit check. |
| [Staging webhook delivery history](staging-webhook-delivery.png) | Gitea's delivery history. The [staging report](STAGING_REPORT.md) identifies the signed event and its HTTP 202 response. |

On 2026-12-28 at 16:49 UTC, the CodeSpider CLI ran a single, non-streaming synthetic probe with `max_tokens: 8` and no retry. Infistar reported 13 input tokens, 1 output token and 0 cached input tokens. CodeSpider measured 3.549 seconds. No production repositories or forge credentials were used.

`go build ./...`, `go vet ./...`, formatting and `go test -p=1 -race -count=1 -v ./...` passed on Go 1.26.11 (30 test-bearing packages, 201 passing top-level tests) for the integration source. See the [test](TEST_REPORT.md), [integration](INTEGRATION_REPORT.md), [performance](PERFORMANCE_REPORT.md), [security](SECURITY_REPORT.md) and [changed-files](CHANGED_FILES.md) reports.

## Referral and release validation

The existing sponsor artwork and affiliate disclosure are preserved. The [optional Infistar referral signup](https://www.infistar.cc/register?aff=IBRAHIMERESUSSEC&ref_source=link) is labeled in the README, guides and CLI setup. Users may [register without a referral](https://infistar.ai/register); there is no automatic redirect or signup.

Authenticated discovery, streaming, JSON mode with thinking disabled, and a live read-only tool round trip passed on Infistar's [`deepseek-v4.1-flash`](https://infistar.ai/models/deepseek-v4-1-flash) route. A subsequent [end-to-end staging run](STAGING_REPORT.md) used a disposable Gitea 1.27.3 server and a synthetic private PR. The forge accepted the published review and commit status. Infistar reported 13,832 total tokens, including 10,752 cached input tokens, for the accepted run. The staging PR was local to the disposable forge; it has no public URL.

Production sign-off remains blocked on actual charge reconciliation and target deployment validation. Before rollout, use a dedicated quota-limited key, reconcile Console → Usage Logs against recorded provider usage, and verify quotas and alerting on the target host. No top-up, production deployment or remote branch publication was performed.
