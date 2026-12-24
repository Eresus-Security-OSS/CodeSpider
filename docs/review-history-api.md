# Review history API

`GET /api/reviews` requires the existing admin bearer token. Results are newest
first and draw only from the store's bounded 100-run history. `offset` defaults
to 0; `limit` defaults to 25 and is capped at 100. `total` counts all matching
records in that retained history, not only the returned page.

Existing `status` matching is case-insensitive. `repo` without `repo_exact=true`
retains its historical case-insensitive substring behavior. Set
`repo_exact=true` to match only a repository prefix followed by `#`, so a query
for `team/api` does not also match `team/api-tools`.
