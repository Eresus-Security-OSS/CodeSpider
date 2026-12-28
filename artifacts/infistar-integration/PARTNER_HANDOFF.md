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

These images come from the running CodeSpider executable or a CodeSpider test process. The TLS test server was local and is not a stand-in for live account validation.

| Capture | What it shows |
| --- | --- |
| [Provider selection](provider-selection.png) | The executable lists Infistar and the existing OpenAI-compatible option. |
| [Provider configuration](provider-configuration.png) | The executable displays both official regions, disclosed signup options, model commands and a successful local config check. |
| [Model selection](model-selection.png) | The real Operations Console shows a model ID selected from local fixture YAML. `fixture-review-chat` is not an Infistar catalog ID. |
| [Agent workflow](agent-workflow.png) | The real review loop uses the native client and tool registry for a two-turn fixture, with accounted token and cache values. |
| [Tool calling](tool-calling.png) | The native SSE contract test assembles indexed, fragmented tool calls. |
| `live-inference.png` | **BLOCKED**: no usable key was available. No image was manufactured or substituted for live inference. |

`go build ./...`, `go vet ./...`, formatting checks and `go test -p=1 -race -count=1 -v ./...` passed on Go 1.26.11 (30 test-bearing packages, 201 passing top-level tests). The official international model and chat endpoints returned `401` without credentials. Authenticated calls, real cache performance and billing remain unverified. See the [test](TEST_REPORT.md), [integration](INTEGRATION_REPORT.md), [performance](PERFORMANCE_REPORT.md), [security](SECURITY_REPORT.md) and [changed-files](CHANGED_FILES.md) reports.

## Referral and release validation

The existing sponsor artwork and affiliate disclosure are preserved. The [optional Infistar referral signup](https://www.infistar.cc/register?aff=IBRAHIMERESUSSEC&ref_source=link) is labeled in the README, guides and CLI setup. Users may [register without a referral](https://infistar.ai/register); there is no automatic redirect or signup.

Before release, use a dedicated test key with approved trial credit: verify authenticated discovery, run a single small synthetic probe for the selected route, then exercise one synthetic tool-calling review. Compare reported usage, cache details and billing with Console → Usage Logs and capture live evidence without credentials or private code. If Infistar publishes stable per-model capability or cost fields, integrate them in a separate change. No production deployment, paid operation or branch publication was performed.
