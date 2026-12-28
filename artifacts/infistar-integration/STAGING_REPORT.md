# Live staging: Gitea webhook to published review

**PASS** for signed delivery, live Infistar streaming and review publication. On 2026-12-28, CodeSpider built from `37f4474d94` ran against a real, disposable Gitea 1.27.3 instance bound to loopback. This was not an external staging host or a production deployment. The private repository `staging-author/synthetic-review` contained only synthetic files. The PR author and `codespider` bot were separate accounts; the bot had repository-level access. The staging URL is not public.

## Accepted run

| Check | Observed result |
| --- | --- |
| Forge event | Gitea generated a signed `pull_request_sync` (`synchronized`) event for PR #1. Delivery `18263357-7f0b-4330-8caf-b5a519ab8a2a` returned HTTP 202. CodeSpider did not allow unsigned webhooks. |
| Reviewed head | `79a12a94733720e2d61d4a0535cfbecdffff3212`; CodeSpider recorded `review_completed`, model `deepseek-v4.1-flash`, verdict `COMMENT`, three steps, 10.614 s. |
| Published to Gitea | Review #1 by `codespider`, one inline comment, summary comment #8, and `codespider/review: success` on that head; verified through the forge API and UI. The agent used live Infistar, and the published inline finding came from CodeSpider's deterministic analyzer. |
| Infistar usage | Three completed SSE responses: 13,277 input, 555 output, 13,832 total tokens. CodeSpider's run total matched its provider counters. Infistar reported 10,752 cached input tokens across the three responses. Mean SSE duration: 3.403 s; mean first-delta latency: 2.552 s. |

[Published review and commit check](staging-gitea-review.png) · [Gitea delivery history](staging-webhook-delivery.png). The delivery image shows the successful final-head event and the earlier failed delivery without expanding any request details.

## Setup corrections and budget

- The first delivery was rejected by Gitea's callback allowlist and did not reach CodeSpider. The disposable forge's documented IPv4 allowlist was set to `127.0.0.1/32`. Reopening the same PR returned HTTP 202, and the text-only change took the existing deterministic shortcut with zero model calls.
- The first Go change exercised live streaming. Under a 128-token output cap, a later completion was incomplete; CodeSpider published no review on that head, marked the commit check `error`, and did not replay the run. Two completed responses reported 8,468 tokens. The rejected partial completion is not included in this subtotal.
- One explicit retest used a new synthetic head and a 384-token output cap. Staging kept one worker, a three-step application limit and zero automatic inference retries. The model, review and totals above refer to this retest. Across both live attempts, CodeSpider recorded 22,300 tokens from completed responses; this is not an invoice or an account-wide total.

## Release limits

Exact staging credentials were absent from the checked process logs, protected status response, audit log, published review objects and visible page text. No production data, production deployment, remote branch publication, merge or top-up was used. The account's actual charge and quotas were not verified. Before production sign-off, reconcile the run in Infistar Console → Usage Logs and validate the deployment configuration, quota and alerting on the target host.
