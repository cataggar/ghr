# Usage

```text
ghr list [--ids|--tags|--install|--full|--json]   List installed tools
ghr install <source> ["?<query>"] [<pubkey>] ...  Install or replace tools by stable ID
ghr uninstall <id> [<id> ...]                   Remove one or more installed IDs
ghr download <spec> [<pubkey>] [<spec> ...]       Download one or more release assets
ghr link <id>|[--path] <name>                     Link Windows commands into WSL
ghr unlink <id>|[--path] <name>                   Remove ghr-created WSL links
ghr path add [--dry-run]                         Add ghr's bin dir to your user PATH
ghr path [bin|tools|cache]                       Show ghr directories
ghr minisign generate [--repo owner/repo]        Create a signing key and configure repository secrets
ghr minisign sign <file> [<file> ...]             Sign release artifacts with a minisign key
ghr version [--target]                          Print version or build target and exit
ghr -h | --help                                 Print this help and exit
```

Each install `<source>` is `owner/repo[@tag]`, `owner/repo/tool[@tag]`,
`owner/repo/file[@tag]`, a GitHub release-download URL, or a direct URL. GitHub
sources derive the stable lowercase ID `owner/repo`, or `owner/repo/tool` for a
tool selected by name; direct URLs require `?id=<id>`. A quoted query token can set `id`, repeat
`alias=<source>:<published>`, and set `minisign`. A 56-character
`RW`/`RU`-prefixed key immediately after a source remains supported.
Reinstalling an existing ID replaces it transactionally.

Run `ghr <command> --help` for complete syntax and examples.

> [!IMPORTANT]
> **Breaking change in v0.8.0:** the `help` command and positional help
> aliases were removed. Replace `ghr help` with `ghr --help`, and replace
> `ghr <command> help` with `ghr <command> --help` (on `install`, `download`,
> and `minisign generate`, `-h` is the short flag for `--hostname <host>`).

## Examples

Install the latest release of a tool:

```sh
ghr install burntsushi/ripgrep
```

Install a specific version:

```sh
ghr install bytecodealliance/wasmtime@v44.0.1
```

Install one tool from a release that ships several. ghr picks the build for your
platform:

```sh
ghr install wazig-dev/wazig/wazigl@v1.0.0-beta.1
```

Without a tool's name, ghr installs the default one, normally the tool named after
the repository.

Install several tools in one invocation (shared HTTP client and authentication):

```sh
ghr install burntsushi/ripgrep@15.1.0 sharkdp/fd@v10.2.0
```

Keep two releases from one repository under independent IDs and commands:

```sh
ghr install burntsushi/ripgrep@14.1.0 "?id=rg-14-1-0&alias=rg:rg-14-1-0"
```

```sh
ghr install burntsushi/ripgrep@14.1.1 "?id=rg-14-1-1&alias=rg:rg-14-1-1"
```

Replace one ID:

```sh
ghr install burntsushi/ripgrep@14.1.1 "?id=rg-14-1-0&alias=rg:rg-14-1-0"
```

List installed tools as shell-ready install commands:

```sh
ghr list
# ghr install burntsushi/ripgrep@14.1.1 "?id=rg-14-1-0&alias=rg:rg-14-1-0"
```

`--install` explicitly selects the same output. Use `ghr list --ids` for bare
canonical IDs, `ghr list --tags` for raw tagged arguments,
`ghr list --full` for the detailed human report, or `ghr list --json` for
machine-readable definitions. These output flags are mutually exclusive.

All formats are alphabetical, ignoring ASCII case. Default/`--install` and
`--tags` sort by displayed source, with install IDs breaking ties.
`--ids`, `--full`, and `--json` sort by canonical install ID. Shell quoting does
not affect the order.

Each default/`--install` line starts with `ghr install`, uses POSIX-shell quoting,
and includes `--bin` for stored binary selections.

Show raw tagged arguments:

```sh
ghr list --tags
# burntsushi/ripgrep@14.1.1 ?id=rg-14-1-0&alias=rg:rg-14-1-0
```

`--tags` output contains raw, unquoted arguments without a `ghr install` prefix
or binary filters (`--bin`). Both formats include the installed GitHub tag,
stored asset selectors, necessary IDs, aliases, minisign keys, and non-default
verification options. Use `--json` to inspect the original binary selection.
Query tokens do not need quotes in the install action's `tools: |` input.
Raw tagged output is not shell-escaped; use the default/`--install` for shell
commands.

Legacy or incomplete definitions use available recorded information best-effort,
without warnings. Direct URLs are preserved rather than given an invented tag;
release tags and URLs do not guarantee immutable content.

Remove only that ID:

```sh
ghr uninstall rg-14-1-0
```

Install Minisign itself, verifying with its Minisign public key:

```sh
ghr install jedisct1/minisign@0.12 RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3
```

## WebAssembly tools

Some releases ship a tool as a WebAssembly module that runs in
[Wasmtime](https://wasmtime.dev/):

```sh
ghr install bytecodealliance/wasmtime@v52.0.0 wazig-dev/wazig@v1.0.0-beta.1
```

`ghr install` compiles the module to native code for your machine, so the tool
starts quickly from its first run. For this `wazig`, startup drops from about
150 ms to 25 ms on an Apple silicon Mac. The native copy takes 59 MB of disk
space, and `ghr uninstall` removes it.

ghr makes a new copy on the next run after Wasmtime changes, or if Wasmtime was
not on `PATH` during the install. When it cannot make one, it runs the module
itself.

Set `GHR_PRECOMPILE=0` to turn this off for installs and runs. A tool installed
by a version of ghr without this feature gets it when you install the tool again.

A release can ship WebAssembly tools and native builds. `ghr install owner/repo`
installs the tool named after the repository: its WebAssembly module if there is
one, otherwise its native build. Add a tool's name to install another one.
