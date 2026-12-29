# Use Infistar with CodeSpider

[Read this guide in Turkish](infistar.tr.md).

Infistar is an optional LLM provider for defensive code review. It does not replace your GitHub or Gitea configuration. The review daemon sends review context, such as pull request diffs, to the configured LLM. Check your organization's policy and Infistar's data terms before using it on a private repository.

## Create an account and API key

1. [Register without a referral](https://infistar.ai/register), verify your email, and sign in. If you prefer, use the [optional referral signup link](https://www.infistar.cc/register?aff=IBRAHIMERESUSSEC&ref_source=link). The referrer may benefit if Infistar's [referral terms](https://doc.infistar.ai/en/promotion/affiliate-promotion) are met. CodeSpider does not require the referral.
2. In **Console → Token Management → Add Token**, create a separate key for CodeSpider. Choose a group with access to the models you need and set a quota suitable for review traffic. See Infistar's [key and permission guide](https://doc.infistar.ai/en/integration-guides/authentication-permissions).
3. Inject the key into the CodeSpider process as `INFISTAR_API_KEY`, or mount it as a private file and set `llm.infistar_api_key_file` to its path. The configured key file takes precedence over the environment. On Unix, use a regular file with no group or other access (such as mode `0600`). Prefer an absolute path; relative paths resolve from the process's working directory. Do not put the key itself in YAML, pass it on the command line, or commit it. `llm.api_key` is not accepted for Infistar.
4. Check **Console → Wallet** for available credit before inference. Use **Console → Usage Logs** to check actual charges.

CodeSpider uses `https://infistar.ai/v1` by default. For mainland China, set `llm.base_url: https://infistar.cc/v1`. Use the official base, ending in `/v1`, rather than a full endpoint path or the retiring Coneverse address.

## Find and select exact model IDs

Run the model list with `INFISTAR_API_KEY` set. It does not read your normal daemon configuration or need forge credentials:

```sh
codespider providers infistar models
```

To use a regional base or a mounted key file, pass a YAML file with `-f`. For discovery, the file needs only the Infistar settings, not a model or forge configuration. A mainland China example with a secret mount:

```yaml
llm:
  provider: infistar
  base_url: https://infistar.cc/v1
  infistar_api_key_file: /run/secrets/infistar-api-key
```

```sh
codespider providers infistar models -f codespider.yaml
```

The authenticated list prints sorted, exact IDs for your key and its group. Copy the ID, including any prefix, punctuation or casing. Look up that ID in [Model Square](https://infistar.ai/pricing) and confirm that it supports **Chat Completions** and the features your review needs, including tool calling when required. The [Models API](https://doc.infistar.ai/en/api-reference/models) does not confirm endpoint compatibility, streaming, JSON mode, reasoning options, tool calling, caching, or context and output limits for each model.

Set the primary `llm.model` and, if desired, `llm.fast_model` in your daemon configuration. Replace the example value below with the exact ID you selected. Enable streaming or set reasoning effort only after confirming support on that route. Set an output limit large enough for the review task.

```yaml
llm:
  provider: infistar
  model: "EXACT_MODEL_ID"
  stream: false
  max_output_tokens: 4096
```

Keep your existing forge and daemon settings. Verify membership before running a review:

```sh
codespider providers infistar check -f codespider.yaml
```

`check` fetches the authenticated catalog and checks the selected primary and optional fast IDs. It reports configured options separately and does not send an inference request. A listed model can still reject a chat request or a model-specific option.

The review agent executes returned tool calls in order. Streaming, the output cap and reasoning effort apply only to the primary ID. For another selected ID, CodeSpider omits those options rather than assuming compatibility. Restart the daemon after changing the provider, credential or primary model. The Operations Console shows the active provider and model; the protected `/status` endpoint includes provider-reported usage and streaming timings.

## Probe a model only when authorized

If you have permission to run billable inference, use a probe to test one mode:

```sh
codespider providers infistar probe -model 'EXACT_MODEL_ID' -f codespider.yaml
codespider providers infistar probe -model 'EXACT_MODEL_ID' -stream -f codespider.yaml
codespider providers infistar probe -model 'EXACT_MODEL_ID' -json-mode -f codespider.yaml
```

For Infistar's `deepseek-v4.1-flash`, use `-json-mode -no-thinking` for the bounded JSON probe. The opt-in `-no-thinking` flag sends `thinking: {"type":"disabled"}` for this request only. Do not pass it on routes that do not document the toggle.

Without `-f`, the probe uses the international base and `INFISTAR_API_KEY`. Each invocation sends one fixed synthetic Chat Completions request, requests at most 32 output tokens, and does not retry. Ctrl-C cancels the local request. CodeSpider prints no source, prompt, or model response. The JSON-mode probe checks for a valid JSON object, not schema conformance. The streaming and JSON flags are mutually exclusive. A successful probe confirms only the selected mode for that request, not tool calling or support across all routes.

The probe reports duration, time to first token, token counts and cached prompt tokens only when available. Missing usage or cache details do not mean zero. Infistar [documents automatic prompt-prefix caching](https://infistar.ai/openai-compatible-api) on supporting routes; keep repeated prompt prefixes stable where possible and check Usage Logs for actual cost. The probe does not estimate a monetary charge.

## Troubleshoot catalog and inference errors

| Result | What to check |
| --- | --- |
| `401` | The key is complete and enabled. If a key file is configured, verify that file rather than the environment variable. |
| `402` | Console Wallet has enough available credit for the route. |
| `403` | The key's group and account permissions allow access. |
| `404` or selected ID not listed | The regional base ends in `/v1`; the ID matches the authenticated list exactly; Model Square lists Chat Completions. |
| `400` or `422` during a probe | The model and route accept the requested option, including the output limit and JSON mode where used. |
| `429` | Review account, key and route limits or upstream capacity. Wait before another authorized probe. |
| No usage or time to first token | The route may not include usage. First-token timing measures streamed content when received. |

If CodeSpider reports an incomplete completion with a low `llm.max_output_tokens` setting, check whether reasoning and tool arguments exhausted the output budget. Increase the cap deliberately and rerun only after checking the previous run and its usage. On the synthetic DeepSeek staging PR, 128 tokens was too low for one turn; a single retest with 384 completed. This is not a recommended default for other PRs.

See [Infistar's HTTP troubleshooting guide](https://doc.infistar.ai/en/troubleshooting/http-status-troubleshooting) for provider-specific help. Share the HTTP status when asking for help, not the key, prompt or raw response body.

[Integration PR #79](https://github.com/Eresus-Security-OSS/CodeSpider/pull/79) records authenticated discovery, a non-streaming probe on `gpt-4.1-nano`, and live streaming, JSON mode and a read-only tool round trip on `deepseek-v4.1-flash`. The [post-rebase Gitea staging run](https://github.com/Eresus-Security-OSS/CodeSpider/pull/79#issuecomment-8158968543) verified signed webhook delivery and review publication with DeepSeek. This was not a production deployment. Reconcile actual charges and verify the target deployment before rollout.
