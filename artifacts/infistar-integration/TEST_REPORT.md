# Infistar test report

## Final source verification

Go 1.26.11, Darwin arm64. All commands below completed on the final Go sources.

| Command | Result |
| --- | --- |
| `gofmt -l` on changed Go files | PASS: no unformatted files |
| `go build ./...` | PASS: all packages build and typecheck |
| `go vet ./...` | PASS: repository static checks |
| `go test -p=1 -race -count=1 -v ./...` | PASS: 30 test-bearing packages, 201 passing top-level tests, zero top-level skips |
| Build and run the `codespider` executable | PASS: provider list, setup, local config check and missing-key failure exercised in a PTY; real dashboard rendered the active provider and fixture model |

An intermediate build caught an existing retry-classifier caller that needed to be preserved. The final code separates replay from upstream-health reporting and covers both. The first parallel race run failed with `no space left on device` (including a log-write assertion). The full suite passed on the same sources using `-p=1`; no tests were disabled or excluded.

## Infistar coverage

| Requested area | Evidence |
| --- | --- |
| Unit and configuration | `TestInfistarConfiguration`, `TestInfistarConfigurationRejectsUnsafeInputs`, `TestInfistarPrivateSecretFile`, `TestProvidersLocalHelpAndUnsafeArguments` |
| TLS HTTP contract, valid and invalid authentication, balance, pooling | `TestInfistarChatWireOptionsAndConnectionPool`, `TestInfistarOfficialURLsOnly`, `TestInfistarVerifiesTLSAndRejectsRedirectsAndProxy`, `TestInfistarRedactsFailuresAndNeverReplaysAmbiguousRequests` |
| Model discovery and TTL | `TestInfistarModelDiscoverySharesFlightWithoutSharingCallerCancellation`, `TestInfistarModelDiscoveryCancelsAbandonedFlightAndDoesNotCacheErrors`, `TestProvidersInfistarCheckSeparatesCatalogAndCapabilities` |
| Streaming, multi-tool assembly, JSON mode | `TestInfistarStreamReassemblesChoicesToolsWhitespaceAndUsage`, `TestInfistarReturnsAtDoneWithoutWaitingForEOF`, `TestInfistarRejectsIncompleteOrOversizedStreams`, `TestInfistarJSONModeRejectsNonObjectTextButAllowsToolTurns` |
| Timeout, cancellation, rate limits, retry safety | `TestInfistarRequestDeadlineAndCallerCancellation`, `TestInfistarRetriesOnlyExplicitRateLimit`, `TestReviewQueueDoesNotReplayPotentiallyBilledInference`, `TestReviewQueueObservesInfistarRateLimitWithoutReplaying` |
| Credential exposure | `TestInfistarDropsReflectedCredentialIncludingEscapedArguments`, `TestProvidersInfistarDoesNotExposeSecrets`, `TestSubprocessEnvOmitsInfistarCredential`, `TestInfistarStatusIsProtectedAndContainsNoCredentials` |
| Token tracking and agent end to end | `TestInfistarUsageDoesNotEstimateMissingCounts`, `TestInfistarReportedTokenTotalsSaturate`, `TestInfistarStreamingReviewAgentWorkflow`: the native client exchanges two streaming turns with a loopback TLS server and the real registry supplies a diff and stages a review. |
| Existing providers and review workflows | The full suite exercised the generic OpenAI-compatible wire format, retry/reasoning behavior, Gitea/GitHub clients and webhook/worker flows. No third-party account or production forge was used. |

## Live verification: PASS for discovery and non-streaming inference

On 2026-12-28 at 16:49 UTC, the CodeSpider CLI used the official international Infistar API. Authenticated discovery returned 199 model IDs and included `gpt-4.1-nano`. The CLI then ran exactly one non-streaming Chat Completions request on that model with a fixed synthetic prompt, `max_tokens: 8`, and zero retries. It returned text and exited `0`.

| Client observation | Value |
| --- | --- |
| Input / output / total tokens | 13 / 1 / 14 |
| Cached input tokens | 0 (explicitly reported) |
| End-to-end duration | 3.549 s |

[Live CLI capture](live-inference.png) shows the recorded PTY output. The earlier unauthenticated endpoint checks returned `401`; the offline fixtures are separate from this live run.

## DeepSeek V4.1 Flash live verification: PASS

Infistar listed [`deepseek-v4.1-flash`](https://infistar.ai/models/deepseek-v4-1-flash) for the supplied key. The following calls used the official international gateway, synthetic input, and no automatic retries.

| Case | Result | Output cap | Input / output / total tokens |
| --- | --- | ---: | --- |
| Native CLI streaming | Text arrived over SSE. Duration 3.853 s; TTFT 2.661 s. | 32 | 36 / 25 / 61 |
| Native CLI JSON object mode | Passed with `-json-mode -no-thinking`. Duration 2.646 s. | 32 | 43 / 6 / 49 |
| Native tool request | Live model requested `get_pr_diff`; the local harness dispatched it through the real CodeSpider registry. | 96 | 383 / 44 / 427 |
| Native tool follow-up | Live model consumed the tool result; the loopback test server returned HTTP 200. | 96 | 477 / 30 / 507 |

Default-thinking JSON probes did not pass reliably: the native path rejected a non-object result, while a direct contract diagnostic returned a JSON object. A second contract diagnostic confirmed that Infistar accepts [DeepSeek's explicit non-thinking toggle](https://api-docs.deepseek.com/guides/thinking_mode/). The native CLI passed at 32 output tokens after adding the opt-in toggle and simplifying the synthetic JSON prompt. Usage on failed probe attempts was not available in the CLI. The table is not a billing statement.

[DeepSeek live capture](live-deepseek-validation.png) shows recorded CLI and loopback harness output, not a mock provider. Those probes did not involve a real forge PR.

The updated source passed formatting, `go build ./...`, `go vet ./...` and `go test -p=1 -race -count=1 -v ./...` on Go 1.26.11 (30 test packages, 201 top-level passes, zero skipped). The first race run could not read entries from the shared Go build cache; the full rerun passed using an isolated cache without changing or disabling any test.

## Signed Gitea staging review: PASS

[Live staging report](STAGING_REPORT.md): Gitea delivered an authenticated PR event (HTTP 202). CodeSpider streamed three completed responses from `deepseek-v4.1-flash`; Gitea recorded the review, its inline comment, the sticky summary and `codespider/review: success` on the tested head. The first Go fixture run failed closed after an incomplete response under a tighter output cap. Its failure and the single explicit retest are recorded in the staging report. Account quota and actual charges remain unverified.
