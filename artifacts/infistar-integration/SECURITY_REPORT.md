# Infistar security review

| Boundary | Control |
| --- | --- |
| Credential source | CodeSpider reads `INFISTAR_API_KEY` from the service environment or a private regular file. It rejects an inline `llm.api_key` for Infistar and does not persist the resolved key. The named environment variable is stripped from production Git, language analyzer and sandbox subprocesses. |
| Destination | Only `https://infistar.ai/v1` and `https://infistar.cc/v1`. No URL user info, custom host, custom port, query or redirects. Infistar does not use environment proxy configuration. Normal TLS verification and minimum TLS 1.2 remain enabled. |
| Errors and telemetry | Native HTTP errors have fixed, actionable messages instead of upstream response bodies. Model IDs are validated before display. `/status` uses the existing admin boundary and adds numeric provider usage and timing, not credentials, prompts, response bodies or request headers. These provider metrics are not sent to Infistar. Existing review-context settings, including opt-in review telemetry sharing, still apply. |
| Repository data | Selecting Infistar sends review prompts and authorized tool results to the selected external API. Discovery and connection checks send no source code. The opt-in probe sends a fixed synthetic prompt only. Do not enable Infistar for repositories whose data policies forbid external model processing. |
| Model output and tools | Incomplete streams never reach the registry. Complete calls still pass through the existing registry, policy, path and publication controls; multiple tool calls execute in order. No tool permission or provider-specific side-effect permission was added. |
| Configuration changes | The provider, credential and primary model require a daemon restart. `SIGHUP` cannot apply a different provider’s fast model to the running connection. Documentation and onboarding links are user-initiated. |

The [live staging review](STAGING_REPORT.md) used only synthetic repository files. Native Gitea webhooks arrived signed and unauthorized write automation remained disabled. The exact test and staging credentials did not appear in the checked daemon and forge logs, visible page text, protected status, audit log or published API responses.

Read the [API contract](API_CONTRACT.md) and [test report](TEST_REPORT.md) for evidence. The review does not establish Infistar service-side security, protect against arbitrary transformations by a malicious provider, or harden an operator account with access to the daemon’s files or process memory. Use a dedicated key with a quota and rotate it through the secret manager.
