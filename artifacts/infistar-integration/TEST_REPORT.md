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

## Live verification: BLOCKED

The public international model and chat endpoints returned the documented HTTP `401` without credentials. No usable Infistar key was available in the environment or project configuration. Authenticated model membership, real streaming, tools, JSON mode, account quota, cache hits and billing were not tested. No paid inference, account creation or top-up was performed. Offline fixtures are not live results.
