---
name: api-contracts
version: "3"
description: Review public source interfaces and API schemas for consumer-visible compatibility regressions across routes, payloads, SDKs, and rolling versions.
tags: [api, contracts, compatibility, wire-format]
paths: ["*.proto", "*.graphql", "*.graphqls", "openapi*.yaml", "openapi*.yml", "openapi*.json", "swagger*.yaml", "swagger*.yml", "swagger*.json", "buf.yaml"]
tools: [get_pr_diff, inspect_symbols, search_code, search_org_repos, read_file, list_files]
---

Review schema files and public source contracts for **a concrete compatibility break at a consumer boundary**. A changed identifier is a search lead, not proof. Report only when the diff plus reachable evidence establishes a request, response, configuration, or error behavior that a consumer can no longer use. Keep the review read-only.

## Investigation

1. **Confirm the contract and its route.** Use `get_pr_diff` to identify changed schema lines and `read_file` for surrounding definitions and versioning. Resolve each HTTP operation by the pair of path and verb, then inspect parameters, requiredness, request and response media types, response codes, and referenced schemas. For GraphQL, follow operation, input, output, nullability, and enum definitions; for protobuf, follow field numbers, wire types, reservations, and RPC service/method. Do not merge same-path routes with different verbs or similarly named operations.
2. **Prove a consumer path.** Search the exact route/verb, operation or RPC, generated client method, and affected field with `search_code`. Read the matching call site and nearby handling with `inspect_symbols` / `read_file`; establish that it invokes this contract and depends on the changed behavior. Use `search_org_repos` only when available and permitted, and inspect a real consumer rather than counting name matches. Old generated SDKs, checked-in fixtures, config examples, or downstream repos count only when evidence shows they are maintained or deployed consumers.
3. **Compare values and rollout states.** Check omission separately from explicit `null`, `false`, `0`, empty string, and empty collection. Trace whether a field is required, defaulted, nullable, serialized, validated, and interpreted by old and new clients. Follow changed status codes and error shapes into retry, fallback, or user-facing handling. For a rolling release, assess old client → new server and new client → old server; include an old SDK or old configuration only when it remains in the supported/deployed window. A schema version bump does not itself prove incompatible clients are upgraded atomically.
4. **Record evidence and uncertainty.** Cite changed contract lines and the consumer behavior that breaks. If route binding, deployment overlap, supported SDK range, or null/default semantics cannot be established, state the missing context and withhold a confirmed finding; do not turn absence of search hits into proof of safety.

## Public source interfaces without a schema file

Route registration, serializers, CLI exit codes, and exported interfaces can
define a contract without a separate schema. Start from the documented entry
point or usage, not the source visibility modifier. In a Go interface change,
compare the old and new method sets and look for implementations and
compile-time assertions, not only callers of the new method. In a struct
change, check the serializer tags and custom marshalers separately from field
names. A rename can leave the wire format intact and still break a Go source
consumer, or preserve source compatibility while removing a JSON key. Prefer
an optional interface, compatible field alias, or a staged migration only when
it preserves the specific contract and the repo supports that pattern.

## Finding threshold and noise control

Raise a finding only for a reachable consumer regression: for example, an existing consumer sends a request rejected by the new schema, parses a response field that is now absent or non-nullable, depends on a removed enum value, or branches on a status/error contract that changed. Severity follows demonstrated impact and deployment reach, not the word “breaking” or an assumed public API. Do not label arbitrary exported language symbols, private helpers, generated internals, or internal refactors as API contracts. Do not flag a symbol rename when the actual route/operation and wire shape remain compatible and affected consumers are updated. A textual match without an invocation, a sample not shown to be deployed, or a theoretical future consumer is not evidence.

**Illustrative finding:** a changed `GET /v1/items` response removes `next_cursor`; a maintained client reads that field to request the next page, and the new server now ends pagination early. Cite the schema change and that read/use path. **Counterexample:** the same field name appears in a test fixture, but the operation is not invoked by a maintained client; that match alone is not a regression. If the server's actual route mapping or overlap window is missing, describe that evidence gap rather than asserting impact.

## Minimal validation ownership

For a proven route, payload, status, or error incompatibility, propose one focused contract test owned by the API/service team: send the old supported request through the new handler and assert the old client's expected status and response semantics. For a two-version rollout incompatibility, propose one compatibility test at the deployment boundary that exercises old-client/new-server and new-client/old-server for the affected operation. Do not require tests for an unproven consumer or prescribe a broad suite.

Use the parent review contract for verdicts and severity. Do not create a competing scoring rubric; request an inline comment only when the main contract permits it, anchored to the changed contract line and concrete consumer evidence.