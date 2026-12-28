# Infistar performance and usage

| Measure | Local behavior | Limit |
| --- | --- | --- |
| Catalog requests | Successful key-scoped lists are cached for 5 minutes in the client. Concurrent callers share a refresh; `WithModel` shares the catalog and connection pool. | Each independent CLI process has its own cache. Failed refreshes are not treated as successful lists. |
| Connections | One private HTTP transport per native client; keep-alive and connection reuse. Bounded response bodies and SSE events. | No transport failover to a different provider or domain. |
| Inference retries | Only explicit HTTP 429 gets a turn-level retry. `Retry-After` is honored within the bounded wait; exponential jitter is used without a server hint. No retry on ambiguous failures or partial streams. | Exact upstream rate limits vary by route. CodeSpider exposes reported numeric headers without guessing reset units or imposing a shared account rate across workers. |
| Stream timing | The client records first response delta and total latency; protected `/status` exposes cumulative nanoseconds and sample counts. | Fixture verifies measurement semantics, not production latency. If a stream returns tool deltas first, that is what TTFT measures. |
| Prefix caching | CodeSpider preserves the shared message prefix. Infistar applies automatic prefix caching where supported. Reported `cached_tokens` increments cache reads and measured hit/miss counts. | Unknown cache usage is not a miss. The staging sample is not an account-wide hit rate or a measure of cost savings. |
| Context and billing | Existing review-step, total-token and time budgets remain in place. The primary model can have a `max_tokens` output cap. | The current branch has no lossless chat-history compactor or account-specific model tokenizer. Exact context windows and invoiced cost come from Model Square and Console → Usage Logs. |

The live `deepseek-v4.1-flash` stream completed in 3.853 seconds with TTFT of 2.661 seconds and 61 reported tokens. Its non-thinking JSON probe completed in 2.646 seconds with 49 reported tokens. The initial non-streaming `gpt-4.1-nano` probe completed in 3.549 seconds with 14 reported tokens.

The [accepted staging review](STAGING_REPORT.md) took 10.614 seconds. Three SSE responses averaged 3.403 seconds per stream and 2.552 seconds to the first delta; Infistar reported 10,752 cached input tokens out of 13,277 input tokens. These are observations from one run, not a latency or cache savings benchmark. Numeric request headers did not establish a reliable account quota: the observed remaining count exceeded the reported limit. No billed amount was verified. See the [test report](TEST_REPORT.md) and [API contract](API_CONTRACT.md).
