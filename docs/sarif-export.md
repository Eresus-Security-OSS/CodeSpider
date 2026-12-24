# SARIF export

`codespider review --sarif report.sarif <owner/repo#pr>` writes a SARIF 2.1.0 report after a successful review. The destination is replaced atomically, so readers see the previous complete report or the new complete report rather than a partially written JSON document.

Each run includes a driver descriptor for every emitted rule and each result's `ruleIndex` points to that descriptor. A result message uses the finding body, then its title, then a stable rule-based fallback when neither is supplied. Secret findings without a file remain locationless.

The driver version is the running CodeSpider version. Invocation properties record the repository, pull request number, offline mode, and dry-run mode. Evidence state and supporting material remain in result properties; SARIF result levels reflect the finding severity and do not infer suppression or acceptance from evidence state.
