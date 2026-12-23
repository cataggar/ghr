# `ghr install` composite action

Install one or more tools from GitHub releases inside a workflow, and cache
the results across runs.

```yaml
- uses: cataggar/ghr/actions/install@v0.8.0  # pin to the matching ghr release
  with:
    tools: |
      burntsushi/ripgrep@14.1.0 ?id=rg-14-1-0&alias=rg:rg-14-1-0
      burntsushi/ripgrep@14.1.1 "?id=rg-14-1-1&alias=rg:rg-14-1-1"
      sharkdp/fd@v10.2.0
```

Each line of `tools:` is one complete
`source [query-token] [minisign-pubkey]` request. The query token supports
`id=`, repeatable `alias=`, and `minisign=` fields. Quotes around it are
accepted for parity with shell examples but are optional in a YAML block
scalar. A bare inline key remains compatible and overrides the action-level
`minisign:` default. Empty lines and `#` comments are ignored.

The action ships in the same git repository as `ghr` and shares its release
stream: a tag like `v0.8.0` pins **both** the action body and the verified
static `ghr` release the action bootstraps. Pick the tag from
[the releases page](https://github.com/cataggar/ghr/releases); pin to a
specific commit SHA and set `ghr-version` for full reproducibility.

The bootstrap uses the runner-provided Node 24 action runtime. It works in bare
Ubuntu and Debian job containers without Python, `pipx`, `curl`, `gh`, or
package-manager setup.

A cache-hit on subsequent runs restores the complete tool, command, and
transaction state and skips installation. The ID-capable CLI parses and hashes
normalized complete definitions, so request reordering is stable while a
changed source, ID, alias, selection, verification policy, minisign key, state
layout, target ABI (for example, glibc versus musl), or ghr version invalidates
the cache. The action fails with a clear version error if its installed CLI
predates stable-ID cache fingerprints.

## Inputs

| Input               | Default                  | Description |
|---------------------|--------------------------|-------------|
| `tools`             | _(required)_             | One `source [query-token] [minisign-pubkey]` request per line. Query fields configure stable IDs, aliases, and per-request minisign verification. |
| `cache`             | `true`                   | Cache the installed tools across runs. |
| `minisign`          | _(empty)_                | Default base64 minisign public key applied to every `tools:` line that does **not** include its own inline key. When set, ghr requires a `.minisig` sidecar (fail-closed). Inline per-spec keys override this default for that one spec. Without a key, published signatures are noted but not verified. |
| `skip-verify`       | `false`                  | Umbrella: skip every verification step (checksum, minisign, sigstore, GitHub attestation, authenticode). |
| `skip-checksum`     | `false`                  | Skip just the checksum-sidecar verification step. |
| `skip-minisign`     | `false`                  | Skip minisign verification even when a key is configured. |
| `skip-sigstore`     | `false`                  | Skip just the `.sigstore.json` sidecar published as a release asset. Does not affect GitHub's attestation service. |
| `skip-attestation`  | `false`                  | Skip just GitHub artifact attestation verification, which is looked up by digest rather than published as a release asset. |
| `skip-authenticode` | `false`                  | Skip just the Authenticode (Windows PE) verification step. |
| `keep-going`        | `false`                  | Continue past per-spec failures; exit non-zero with a summary if any spec failed. |
| `ghr-version`       | _(exact action tags only)_  | Exact static CLI release. Commit, branch, and floating-tag action refs must set it; ranges and `latest` are rejected. |
| `ghr-sha256`        | _(empty)_                   | Optional independently trusted SHA-256 for the selected ghr archive; it must also match GitHub's asset digest. |
| `ghr-token`         | `github.token`              | Used only for ghr release and provenance API requests. Downstream installs still use `GH_TOKEN`/`GITHUB_TOKEN` from env. |
| `ghr-cache`         | `true`                      | Cache and reverify the exact static ghr archive separately from the installed-tools cache. |

## Outputs

| Output       | Description |
|--------------|-------------|
| `cache-hit`  | `'true'` when the tool cache was restored from a prior run. |

## What it does

1. Resolves one exact static ghr release and verifies its GitHub digest plus
   Sigstore provenance (or an explicit trusted SHA-256), then safely extracts
   it below `$RUNNER_TEMP`.
2. Sets `GHR_TOOL_DIR` and `GHR_BIN_DIR` to `$HOME/.cache/ghr-action/tools`
   and `$HOME/.cache/ghr-action/bin` (so cache paths and symlink targets
   remain stable across runner instances), sets `GHR_CACHE_DIR` to
   `$RUNNER_TEMP/ghr-cache`, and prepends `GHR_BIN_DIR` to `$GITHUB_PATH`.
3. Keeps every source, query token, and optional bare key attached as one
   request, then asks the installed CLI to validate and normalize them.
4. Computes a stable cache key from complete normalized definitions, the state
   layout, `ghr version`, and OS/architecture.
5. Restores the cache via `actions/cache@v4` (pinned by SHA).
6. On cache miss, runs `ghr install` with every complete request as positional
   arguments.
7. Runs `ghr list` as a sanity check.

The cache includes the native copies that ghr makes of
[WebAssembly tools](../../doc/usage.md#webassembly-tools), which for `wazig`
v1.0.0-beta.1 add 59 MB before compression. A runner with a different CPU makes
its own copy on the first run. Set `GHR_PRECOMPILE: '0'` in the job's `env` to
turn this off.

## Examples

### Verify with minisign (action-level default)

```yaml
- uses: cataggar/ghr/actions/install@v1
  with:
    tools: jedisct1/minisign@0.12
    minisign: RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3
```

### Per-spec inline minisign keys

Different tools can be verified against different keys in a single
action invocation. An inline key on a `tools:` line overrides the
action-level `minisign:` default for that spec.

```yaml
- uses: cataggar/ghr/actions/install@v1
  with:
    tools: |
      jedisct1/minisign@0.12 RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3
      burntsushi/ripgrep@14.1.1
      sharkdp/fd@v10.2.0
```

### Skip a single verification step

Selectively bypass one verifier when its sidecar is broken or
unavailable in a given release, while keeping the others active.

```yaml
- uses: cataggar/ghr/actions/install@v1
  with:
    tools: burntsushi/ripgrep@14.1.1
    skip-checksum: 'true'   # checksum-sidecar bypass; minisign + sigstore still apply
```

### Two independent Sigstore forms

`skip-sigstore` and `skip-attestation` are not interchangeable. A release can
carry either, both, or neither, and each is verified on its own:

- **`.sigstore.json` sidecar** — a file the release publishes alongside the
  asset. Controlled by `skip-sigstore`.
- **GitHub artifact attestation** — not a release asset at all. `ghr` looks it
  up from GitHub's attestation API using the downloaded file's SHA-256 digest.
  Controlled by `skip-attestation`.

Attestation lookups go through the GitHub API, so an unauthenticated runner
can hit rate limits. Pass a token, which on GitHub-hosted runners you already
have:

```yaml
- uses: cataggar/ghr/actions/install@v1
  with:
    tools: cli/cli@v2.96.0
  env:
    GH_TOKEN: ${{ github.token }}
```

A lookup that fails for any reason other than "no attestation exists" is
fatal, so a rate limit or an expired token cannot be mistaken for an
unattested artifact. Set `skip-attestation: 'true'` to opt out deliberately.

### Continue past per-spec failures

```yaml
- uses: cataggar/ghr/actions/install@v1
  with:
    tools: |
      burntsushi/ripgrep@14.1.1
      sharkdp/fd@v10.2.0
      maybe/missing@1.0
    keep-going: 'true'
```

## Pinning

The action shares git tags with the `ghr` CLI: `@v0.8.0` references the
action body and selects the matching static release. For full reproducibility,
pin the action to a commit SHA and supply the CLI version independently:

```yaml
- uses: cataggar/ghr/actions/install@<sha> # reviewed action commit
  with:
    ghr-version: v0.8.0
    tools: burntsushi/ripgrep@14.1.1
```

Commit, branch, major-tag, range, and `latest` references never silently select
the latest CLI. The action requires Actions runner 2.336.0 or newer for exact
same-repository action composition.
