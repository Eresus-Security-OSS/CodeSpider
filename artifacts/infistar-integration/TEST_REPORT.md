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

[Live CLI capture](live-inference.png) shows the recorded PTY output. No repository data, prompt text, completion text or credential appears in the capture. The account's charge, quota, live streaming, JSON mode and tool-calling review were not checked. No account was created and no balance was added. The earlier unauthenticated endpoint checks returned `401`; the offline fixtures are separate from this live run.
