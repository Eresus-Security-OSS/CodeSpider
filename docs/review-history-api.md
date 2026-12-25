# Review history API

`GET /api/reviews` requires the existing admin bearer token. Results are newest
first and draw only from the store's bounded 100-run history. `offset` defaults
to 0; `limit` defaults to 25 and is capped at 100. `total` counts all matching
records in that retained history, not only the returned page.

Existing `status` matching is case-insensitive. `repo` without `repo_exact=true`
retains its historical case-insensitive substring behavior. Set
`repo_exact=true` to match only a repository prefix followed by `#`, so a query
for `team/api` does not also match `team/api-tools`.

Add `pr=<number>` with `repo` to select one numeric PR exactly; `pr` must be
positive and invalid or repo-less selectors return HTTP 400. The PR selector
uses the exact repository identity even when `repo_exact` is not supplied.

`head_sha=<sha>` matches the stored head commit SHA exactly, not as a substring.
`stage=<stage>` and `reason=<code>` are case-insensitive exact matches. All
selectors can be combined.

Set `format=csv` or `format=ndjson` to download the filtered page as an
attachment. Both formats use the same `offset` and bounded `limit` as JSON; CSV
escapes cells and prefixes formula-leading cells with an apostrophe. NDJSON
contains one JSON-encoded record per line. Downloads contain only fields
already present in the review-history JSON records and remain protected by the
same admin bearer token.
