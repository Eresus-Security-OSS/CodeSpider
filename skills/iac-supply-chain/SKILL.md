---
name: iac-supply-chain
version: "3"
description: Effective container, deployment, CI provenance, and dependency supply-chain review.
tags: [containers, compose, kubernetes, helm, ci, dependencies, supply-chain]
paths: ["Dockerfile*", "Containerfile*", ".dockerignore", "*compose*.yaml", "*compose*.yml", "k8s/", "kubernetes/", "helm/", "charts/", ".github/workflows/", "go.mod", "go.sum", "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "pyproject.toml", "requirements*.txt", "constraints*.txt", "uv.lock", "poetry.lock", "Pipfile", "Pipfile.lock", "Cargo.toml", "Cargo.lock"]
tools: [get_pr_diff, get_incremental_diff, read_file, search_code, list_files, inspect_symbols, search_org_repos]
---

Review the **effective build-to-runtime path**, not isolated manifest lines. Stay on changed files and configuration they select or consume. Do not run builds, deployments, scripts, proof tests, or security reproductions.

## Workflow

1. Start with `get_pr_diff`; use `get_incremental_diff` for a follow-up only when available. Use `list_files`, `read_file`, and `search_code` to find referenced configs and their consumers. Use `inspect_symbols` only when changed source code is needed to establish how a config value is interpreted. Use `search_org_repos` only when a changed producer/consumer contract crosses repositories and the tool is available.
2. Reconstruct the release path: workflow trigger and ref, reusable workflow inputs, job permissions, build args, image target, and exact context. Follow `uses`/`needs`, matrices, and artifact hand-offs far enough to establish which files and credentials reach the build. A workflow permission or input is a finding only when the changed path grants excess capability or lets untrusted input control a protected release action; do not infer exposure from a name alone.
3. Resolve deployment selection. For Docker, identify the context, `.dockerignore`, selected `--target` (or default final stage), final-stage `USER`, entrypoint, and copied files. For Compose, combine the actual `-f` files, profiles, `extends`, interpolation, and service build settings when those selections are established. For Kubernetes/Helm, trace the applicable chart values and overlays to the effective pod, container, security context, image, and mounts. If the invoking profile, overlay, values file, or target is unknown, do not present one possible configuration as the deployed result.
4. Follow runtime identity and writable paths through mounts. A root builder is not a root runtime finding when the selected final image runs as a non-root user. Conversely, inspect the selected runtime user and the effective volume permissions together; image-layer `chown` does not establish ownership of a mounted host path. Treat required read-only or unwritable state paths as runtime defects only when the app's write requirement is evidenced.
5. For dependencies, connect changed manifests to the lockfile and the command actually used by the release build. Inspect the relevant transitive lockfile delta and existing update automation when the change touches that graph. A Go pseudo-version can legitimately identify an untagged commit; its format alone is not suspicious. A local `replace ../...` is a release defect only if the released build still consumes that module file; do not apply a development override to a distinct release module/modfile. A semver tag expresses policy, not immutability: distinguish documented tag policy from enforced protection or a verified digest. Never claim a CVE or known-vulnerable version without a verified advisory and the exact resolved artifact.

## Checks on the effective configuration

| Boundary | Decision and next evidence |
|---|---|
| Runtime privileges | For a new privileged mode, host mount, added capability, or service account, compare the effective container and binding against the deployment's documented isolation and access requirements. Check that the service actually runs with those permissions, whether they are inherited or overridden, and whether a narrowly scoped alternative preserves its required behavior. Do not assign severity from the setting alone. |
| Release provenance | For changed workflow action refs, image tags, artifact-copy steps, or registry settings, identify who publishes the selected artifact and what pins or verifies it. A documented production digest policy is broken if a live release job now uses a floating artifact with no digest verification; a development tag may intentionally float. |
| Reproducible install | Follow the CI command to its working directory and package manager. Check manifest and lockfile together in that workspace. A test-only or platform-specific lock entry can legitimately be absent from a release install; a frozen install failing on manifest/lockfile disagreement is a concrete build failure. |

## Report / withhold

Report only a concrete regression in the selected build or runtime path, or a demonstrably unmaintained explicit security/release contract. Anchor evidence to an actual changed line and show the shortest chain from changed setting to affected artifact or behavior. Do not report style preferences, a merely old transitive version, root in an unused builder stage, a plausible-but-unselected overlay, or a tag simply because it is a tag. Missing context is not a finding; withhold it rather than inventing defaults. Route any comment through the main review contract; this skill does not define a second severity or verdict scheme.

**Worked examples (illustrative, not repository claims):** A workflow builds with context `./deploy`, while the selected Dockerfile does `COPY go.mod ./` and `go.mod` exists only at repository root: the release build is broken. A minimal validation proposal is for the release-workflow owner to build that exact target with that exact context. Separately, a selected non-root pod mounts a read-only ConfigMap over a directory the configured process must write its queue to: the runtime cannot persist state. A minimal validation proposal is for the deployment owner to check writability of that mounted path as the configured UID. In contrast, `USER root` in an unselected builder stage, or a valid Go pseudo-version in a lockfile, is not a finding by itself.
