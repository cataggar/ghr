//! Shared GitHub-release plumbing used by both `install` and `download`:
//!
//!   - spec parsing (`owner/repo[@tag]` and `owner/repo/file[@tag]`)
//!   - GitHub Releases API lookup
//!   - asset selection (platform-keyword scoring + by-name matching)
//!   - SHA256 + sigstore verification of a downloaded asset
//!
//! `install.zig` keeps everything that's actually about installing a
//! tool (shims, app bundles, tool dir layout, `ghr.json`); `download.zig`
//! reuses the helpers below.

const std = @import("std");
const builtin = @import("builtin");
const archive = @import("archive.zig");
const auth = @import("auth.zig");
const http = @import("http.zig");
const sigstore = @import("sigstore.zig");
const minisign = @import("minisign.zig");
const authenticode = @import("authenticode.zig");
const attestation = @import("attestation.zig");

const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
const Writer = Io.Writer;

const debugLog = http.debugLog;

// ---------------------------------------------------------------------------
// Spec types and parsing.
// ---------------------------------------------------------------------------

/// A parsed `owner/repo[@tag]` spec.
pub const RepoSpec = struct {
    owner: []const u8,
    repo: []const u8,
    tag: ?[]const u8,
};

/// A single positional argument from the install/download CLI: a spec
/// string plus an optional inline minisign public key that immediately
/// followed the spec on the command line. Both slices borrow from argv.
///
/// When `key` is non-null, it has already passed `minisign.looksLikePubKey`
/// (length 56, `RW`/`RV` prefix, decodes to a known algo). The downstream
/// verifier re-parses it with `minisign.parsePublicKey` and surfaces a
/// pointed error if it doesn't decode (covers the rare structural
/// false-positive).
pub const SpecWithKey = struct {
    spec: []const u8,
    key: ?[]const u8 = null,
};

/// Bundle of per-invocation verification skip flags. `skip_verify` is the
/// umbrella (disables every check); the narrow flags suppress one path
/// apiece.
///
/// `skip_sigstore` and `skip_attestation` are deliberately separate. The
/// former suppresses only the release-published `.sigstore.json` sidecar;
/// the latter suppresses only the GitHub-native attestation looked up
/// through the API. A release can publish both, and each is verified
/// independently.
pub const VerifyGates = struct {
    skip_verify: bool = false,
    skip_checksum: bool = false,
    skip_minisign: bool = false,
    skip_sigstore: bool = false,
    skip_attestation: bool = false,
    skip_authenticode: bool = false,

    pub const Verifier = enum {
        checksum,
        minisign,
        sigstore,
        attestation,
        authenticode,
    };

    /// Whether a given verifier is disabled, by its own flag or by the
    /// umbrella. Callers use this rather than reading a field directly so
    /// that each site is correct on its own instead of depending on a
    /// `skip_verify` check somewhere further up.
    pub fn shouldSkip(self: VerifyGates, verifier: Verifier) bool {
        if (self.skip_verify) return true;
        return switch (verifier) {
            .checksum => self.skip_checksum,
            .minisign => self.skip_minisign,
            .sigstore => self.skip_sigstore,
            .attestation => self.skip_attestation,
            .authenticode => self.skip_authenticode,
        };
    }
};

/// CLI positional classifier outcome for one bare argument.
pub const SpecOrKey = union(enum) {
    /// A regular spec — caller should push a new `SpecWithKey` onto its
    /// list.
    spec: []const u8,
    /// A minisign pubkey that follows a prior spec — caller should attach
    /// it to the most recent entry's `key` field.
    key: []const u8,
    /// First positional was a pubkey-shaped token. Caller emits a "lone
    /// key" diagnostic and aborts.
    lone_key,
    /// Pubkey-shaped token, but the previous spec already has one.
    /// Caller emits a "double key" diagnostic and aborts.
    double_key,
};

/// Classify one positional argument from the install/download CLI given
/// the current accumulated entries. Pure: no allocation, no I/O.
///
/// The caller decides how to act on each variant:
///   * `.spec`      — append a new `SpecWithKey` to its list.
///   * `.key`       — set the last entry's `.key` field.
///   * `.lone_key`  — print "key must follow a spec" and exit.
///   * `.double_key`— print "spec already has a key" and exit.
pub fn classifySpecOrKey(arg: []const u8, prior: []const SpecWithKey) SpecOrKey {
    if (!minisign.looksLikePubKey(arg)) return .{ .spec = arg };
    if (prior.len == 0) return .lone_key;
    if (prior[prior.len - 1].key != null) return .double_key;
    return .{ .key = arg };
}

/// Parse `owner/repo[@tag]`. Slices reference the input string.
pub fn parseRepoSpec(s: []const u8) !RepoSpec {
    const slash = std.mem.indexOfScalar(u8, s, '/') orelse return error.InvalidSpec;
    const owner = s[0..slash];
    const rest = s[slash + 1 ..];
    if (owner.len == 0 or rest.len == 0) return error.InvalidSpec;

    if (std.mem.indexOfScalar(u8, rest, '@')) |at| {
        const repo = rest[0..at];
        const tag = rest[at + 1 ..];
        if (repo.len == 0 or tag.len == 0) return error.InvalidSpec;
        // A second '/' inside `rest` (before '@') would mean this is actually
        // a file-spec; the caller should try `parseFileSpec` instead.
        if (std.mem.indexOfScalar(u8, repo, '/') != null) return error.InvalidSpec;
        return .{ .owner = owner, .repo = repo, .tag = tag };
    }
    if (std.mem.indexOfScalar(u8, rest, '/') != null) return error.InvalidSpec;
    return .{ .owner = owner, .repo = rest, .tag = null };
}

/// A `RepoSpec` whose `owner`/`repo`/`tag` strings are heap-owned. Used when
/// the caller needs to construct on-disk paths that must be canonical
/// lowercase regardless of the casing the user typed (GitHub is
/// case-insensitive on slugs; Linux filesystems are not).
pub const OwnedRepoSpec = struct {
    owner: []u8,
    repo: []u8,
    tag: ?[]u8,
    allocator: std.mem.Allocator,

    pub fn deinit(self: OwnedRepoSpec) void {
        self.allocator.free(self.owner);
        self.allocator.free(self.repo);
        if (self.tag) |t| self.allocator.free(t);
    }
};

/// Like `parseRepoSpec` but ASCII-lowercases `owner` and `repo` and copies
/// every field onto `allocator`. `tag` is preserved verbatim (tags are
/// case-sensitive; only the slug halves are canonicalized). Use when
/// building on-disk paths (`<tools>/<owner>/<repo>`); use `parseRepoSpec`
/// for transient borrowing reads.
pub fn parseRepoSpecOwned(allocator: std.mem.Allocator, s: []const u8) !OwnedRepoSpec {
    const sp = try parseRepoSpec(s);
    const owner = try asciiLowerDup(allocator, sp.owner);
    errdefer allocator.free(owner);
    const repo = try asciiLowerDup(allocator, sp.repo);
    errdefer allocator.free(repo);
    const tag: ?[]u8 = if (sp.tag) |t| try allocator.dupe(u8, t) else null;
    return .{ .owner = owner, .repo = repo, .tag = tag, .allocator = allocator };
}

fn asciiLowerDup(allocator: std.mem.Allocator, s: []const u8) ![]u8 {
    const out = try allocator.alloc(u8, s.len);
    for (s, 0..) |c, i| out[i] = std.ascii.toLower(c);
    return out;
}

/// A parsed `owner/repo/file[@tag]` spec. `file` is the asset name (or a
/// case-insensitive substring of it) that the caller wants downloaded.
pub const FileSpec = struct {
    owner: []const u8,
    repo: []const u8,
    file: []const u8,
    tag: ?[]const u8,
};

/// Parse `owner/repo/file[@tag]`. Slices reference the input string.
///
/// The `@tag` separator is the **first** `@` in the string, so asset names
/// containing `@` are not supported (matching `parseRepoSpec`'s convention).
/// `file` must not contain `/`, `\`, and may not be `.` or `..`.
pub fn parseFileSpec(s: []const u8) !FileSpec {
    const at = std.mem.indexOfScalar(u8, s, '@');
    const head = if (at) |a| s[0..a] else s;
    const tag: ?[]const u8 = if (at) |a| blk: {
        const t = s[a + 1 ..];
        if (t.len == 0) return error.InvalidSpec;
        break :blk t;
    } else null;

    const slash1 = std.mem.indexOfScalar(u8, head, '/') orelse return error.InvalidSpec;
    const after_owner = head[slash1 + 1 ..];
    const slash2_rel = std.mem.indexOfScalar(u8, after_owner, '/') orelse return error.InvalidSpec;
    const owner = head[0..slash1];
    const repo = after_owner[0..slash2_rel];
    const file = after_owner[slash2_rel + 1 ..];

    if (owner.len == 0 or repo.len == 0 or file.len == 0) return error.InvalidSpec;
    if (std.mem.indexOfAny(u8, file, "/\\") != null) return error.InvalidSpec;
    if (std.mem.eql(u8, file, ".") or std.mem.eql(u8, file, "..")) return error.InvalidSpec;

    return .{ .owner = owner, .repo = repo, .file = file, .tag = tag };
}

/// URL-decode percent-escapes (`%XX`) and `+` (treat as space is **not**
/// applied — release-download paths use `%20` for spaces). Returns an
/// allocated buffer the caller must free.
fn urlDecode(allocator: std.mem.Allocator, s: []const u8) ![]u8 {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(allocator);
    var i: usize = 0;
    while (i < s.len) {
        const c = s[i];
        if (c == '%' and i + 2 < s.len) {
            const hi = hexNibble(s[i + 1]);
            const lo = hexNibble(s[i + 2]);
            if (hi != null and lo != null) {
                try buf.append(allocator, (hi.? << 4) | lo.?);
                i += 3;
                continue;
            }
        }
        try buf.append(allocator, c);
        i += 1;
    }
    return buf.toOwnedSlice(allocator);
}

/// Decompose a github.com release-download URL into a `FileSpec`. Returns
/// `null` for any URL that doesn't match the canonical
/// `https://github.com/<owner>/<repo>/releases/download/<tag>/<file>` shape
/// — the caller can then decide whether to error out (install) or fall back
/// to a generic URL download (download).
///
/// The returned `tag` and `file` are URL-decoded copies allocated from
/// `allocator`. The caller owns them.
pub const ParsedReleaseUrl = struct {
    owner: []u8,
    repo: []u8,
    tag: []u8,
    file: []u8,

    pub fn deinit(self: *const ParsedReleaseUrl, allocator: std.mem.Allocator) void {
        allocator.free(self.owner);
        allocator.free(self.repo);
        allocator.free(self.tag);
        allocator.free(self.file);
    }
};

pub fn parseGitHubReleaseUrl(allocator: std.mem.Allocator, url: []const u8) !?ParsedReleaseUrl {
    return parseGitHubReleaseUrlForHost(allocator, url, auth.default_github_host);
}

pub fn parseGitHubReleaseUrlForHost(
    allocator: std.mem.Allocator,
    url: []const u8,
    expected_host: []const u8,
) !?ParsedReleaseUrl {
    const uri = std.Uri.parse(url) catch return null;
    if (!std.ascii.eqlIgnoreCase(uri.scheme, "https") and
        !std.ascii.eqlIgnoreCase(uri.scheme, "http")) return null;
    const host = switch (uri.host orelse return null) {
        .raw => |h| h,
        .percent_encoded => |h| h,
    };
    if (!std.ascii.eqlIgnoreCase(host, expected_host)) return null;
    const path = switch (uri.path) {
        .raw => |p| p,
        .percent_encoded => |p| p,
    };

    // Expect /<owner>/<repo>/releases/download/<tag>/<file>
    var it = std.mem.splitScalar(u8, path, '/');
    // Leading empty segment from leading '/'.
    if (it.next()) |first| {
        if (first.len != 0) return null;
    } else return null;
    const owner = it.next() orelse return null;
    const repo = it.next() orelse return null;
    const releases = it.next() orelse return null;
    const download = it.next() orelse return null;
    const tag = it.next() orelse return null;
    const file = it.next() orelse return null;
    if (it.next() != null) return null; // trailing segments not allowed
    if (owner.len == 0 or repo.len == 0 or tag.len == 0 or file.len == 0) return null;
    if (!std.mem.eql(u8, releases, "releases")) return null;
    if (!std.mem.eql(u8, download, "download")) return null;

    const owner_dec = try urlDecode(allocator, owner);
    errdefer allocator.free(owner_dec);
    const repo_dec = try urlDecode(allocator, repo);
    errdefer allocator.free(repo_dec);
    const tag_dec = try urlDecode(allocator, tag);
    errdefer allocator.free(tag_dec);
    const file_dec = try urlDecode(allocator, file);
    errdefer allocator.free(file_dec);

    return .{ .owner = owner_dec, .repo = repo_dec, .tag = tag_dec, .file = file_dec };
}

/// Classification of a positional argument to `install` / `download`.
pub const Classified = union(enum) {
    /// `http://...` or `https://...`
    url: []const u8,
    /// `owner/repo/file[@tag]`
    file_spec: FileSpec,
    /// `owner/repo[@tag]`
    repo_spec: RepoSpec,
};

/// Classify a positional argument. Tries (in order):
///   1. URL with `http`/`https` scheme.
///   2. `parseFileSpec` (three `/`-separated segments).
///   3. `parseRepoSpec` (two `/`-separated segments).
/// Returns `error.InvalidSpec` if none match.
pub fn classifyArg(arg: []const u8) !Classified {
    if (std.mem.startsWith(u8, arg, "http://") or std.mem.startsWith(u8, arg, "https://")) {
        return .{ .url = arg };
    }
    if (parseFileSpec(arg)) |fs| {
        return .{ .file_spec = fs };
    } else |_| {}
    const rs = try parseRepoSpec(arg);
    return .{ .repo_spec = rs };
}

// ---------------------------------------------------------------------------
// GitHub release API types and lookup.
// ---------------------------------------------------------------------------

/// GitHub release asset from the API response.
pub const Asset = struct {
    name: []const u8,
    browser_download_url: []const u8,
    /// GitHub's numeric release-asset identifier. Recorded as durable,
    /// non-sensitive provenance so an install can be identified by
    /// repository/tag/asset identity even when the effective download URL is a
    /// signed redirect that must never be persisted. `null` for fixtures and
    /// responses that omit the field.
    id: ?i64 = null,
    /// The `api.github.com/repos/<owner>/<repo>/releases/assets/<id>` URL.
    /// Unlike `browser_download_url`, this endpoint honors `Authorization`
    /// (with `Accept: application/octet-stream`) for private and
    /// SSO-protected enterprise releases, where `browser_download_url`
    /// redirects unauthenticated requests to an SSO/login page. Empty when
    /// the field is absent from the release JSON.
    url: []const u8 = "",
    /// SHA-256 digest GitHub computes for every release asset at upload
    /// time and exposes inline in the release JSON as `"sha256:<hex>"`
    /// (added 2025-06-03). `null` for assets uploaded before that rollout.
    digest: ?[]const u8 = null,
};

/// `Accept` header value for the GitHub release-asset API endpoint, which
/// makes it return a redirect to the signed download URL instead of asset
/// JSON metadata.
pub const asset_octet_accept = "application/octet-stream";

/// Resolved download URL plus the `Accept` header to send with it.
pub const AssetDownload = struct {
    url: []const u8,
    accept: ?[]const u8,
};

/// Choose how to download `asset`. When an auth token is available and the
/// API asset URL is known, prefer it: the `api.github.com` asset endpoint
/// honors `Authorization` for private and SSO-protected enterprise releases,
/// whereas `browser_download_url` redirects unauthenticated callers to an
/// SSO/login page. Anonymous downloads keep using `browser_download_url` to
/// avoid the stricter unauthenticated `api.github.com` rate limit.
pub fn assetDownload(asset: Asset, have_auth: bool) AssetDownload {
    if (have_auth and asset.url.len > 0) {
        return .{ .url = asset.url, .accept = asset_octet_accept };
    }
    return .{ .url = asset.browser_download_url, .accept = null };
}

/// Parsed release info.
pub const Release = struct {
    tag_name: []const u8,
    assets: []const Asset,
    /// Canonical release URL, e.g.
    /// `https://github.com/mislav/hub/releases/tag/v2.14.2`. GitHub answers
    /// the API for a *renamed or transferred* repository under its current
    /// name, so this is the only place in the response that reveals the
    /// identity attestations are actually filed under. Optional because
    /// older captured fixtures omit it.
    html_url: ?[]const u8 = null,
};

/// Owner/repo from any `https://github.com/{owner}/{repo}/...` URL.
///
/// Deliberately looser than `parseGitHubReleaseUrl`, which only accepts the
/// `/releases/download/{tag}/{file}` shape. The permalink form GitHub
/// recommends in READMEs — `/releases/latest/download/{file}` — does not
/// match that shape, but the repository is still right there in the URL and
/// attestations are keyed by digest, so the attestation stage can still run.
///
/// Returns null for non-github.com URLs and anything without two path
/// segments. Slices borrow from `url`.
pub fn repositoryFromGitHubUrl(url: []const u8) ?attestation.Repository {
    return repositoryFromGitHubUrlForHost(url, auth.default_github_host);
}

pub fn repositoryFromGitHubUrlForHost(url: []const u8, expected_host: []const u8) ?attestation.Repository {
    const scheme = "https://";
    if (!std.mem.startsWith(u8, url, scheme)) return null;
    var rest = url[scheme.len..];
    if (rest.len <= expected_host.len) return null;
    if (!std.ascii.eqlIgnoreCase(rest[0..expected_host.len], expected_host)) return null;
    if (rest[expected_host.len] != '/') return null;
    rest = rest[expected_host.len + 1 ..];

    const owner_end = std.mem.indexOfScalar(u8, rest, '/') orelse return null;
    const owner = rest[0..owner_end];
    rest = rest[owner_end + 1 ..];

    var repo_end = std.mem.indexOfScalar(u8, rest, '/') orelse rest.len;
    // Tolerate a bare `owner/repo?x=y` or `owner/repo#frag`.
    if (std.mem.indexOfAny(u8, rest[0..repo_end], "?#")) |cut| repo_end = cut;
    const repo = rest[0..repo_end];

    if (owner.len == 0 or repo.len == 0) return null;
    return .{ .owner = owner, .repo = repo };
}

/// Canonical `owner/repo` for a release, parsed from its `html_url`.
///
/// The slug the user typed can be stale: `github/hub` still resolves, but
/// GitHub files its releases — and its attestations — under `mislav/hub`.
/// Attestation lookup and repository policy must both use the canonical
/// name, or a renamed repository fails a check it should pass.
///
/// Returns null when `html_url` is absent or not a github.com release URL,
/// leaving the caller to fall back to the requested slug.
pub fn canonicalRepository(release: Release) ?attestation.Repository {
    return canonicalRepositoryForHost(release, auth.default_github_host);
}

pub fn canonicalRepositoryForHost(release: Release, expected_host: []const u8) ?attestation.Repository {
    const url = release.html_url orelse return null;
    const scheme = "https://";
    if (!std.mem.startsWith(u8, url, scheme)) return null;
    var rest = url[scheme.len..];
    if (rest.len <= expected_host.len) return null;
    if (!std.ascii.eqlIgnoreCase(rest[0..expected_host.len], expected_host)) return null;
    if (rest[expected_host.len] != '/') return null;
    rest = rest[expected_host.len + 1 ..];

    const owner_end = std.mem.indexOfScalar(u8, rest, '/') orelse return null;
    const owner = rest[0..owner_end];
    rest = rest[owner_end + 1 ..];

    const repo_end = std.mem.indexOfScalar(u8, rest, '/') orelse rest.len;
    const repo = rest[0..repo_end];

    if (owner.len == 0 or repo.len == 0) return null;
    return .{ .owner = owner, .repo = repo };
}

/// URL-encode a tag for use in the GitHub API path.
/// Handles '+' -> '%2B' and other special characters.
pub fn urlEncode(allocator: std.mem.Allocator, s: []const u8) ![]u8 {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    for (s) |c| {
        switch (c) {
            '+' => try buf.appendSlice(allocator, "%2B"),
            ' ' => try buf.appendSlice(allocator, "%20"),
            '#' => try buf.appendSlice(allocator, "%23"),
            '?' => try buf.appendSlice(allocator, "%3F"),
            '&' => try buf.appendSlice(allocator, "%26"),
            '%' => try buf.appendSlice(allocator, "%25"),
            else => try buf.append(allocator, c),
        }
    }
    return buf.toOwnedSlice(allocator);
}

pub const ParsedRelease = struct {
    parsed: std.json.Parsed(Release),
    body: []u8,
    allocator: std.mem.Allocator,

    pub fn deinit(self: *ParsedRelease) void {
        self.parsed.deinit();
        self.allocator.free(self.body);
    }
};

pub fn getRelease(
    allocator: std.mem.Allocator,
    client: *std.http.Client,
    owner: []const u8,
    repo: []const u8,
    tag: ?[]const u8,
    auth_header: ?[]const u8,
) !ParsedRelease {
    return getReleaseForHost(allocator, client, owner, repo, tag, auth_header, auth.default_github_host);
}

pub fn getReleaseForHost(
    allocator: std.mem.Allocator,
    client: *std.http.Client,
    owner: []const u8,
    repo: []const u8,
    tag: ?[]const u8,
    auth_header: ?[]const u8,
    github_host: []const u8,
) !ParsedRelease {
    const api_base = try auth.githubApiBaseUrl(allocator, github_host);
    defer allocator.free(api_base);
    const url = if (tag) |t| blk: {
        const encoded_tag = try urlEncode(allocator, t);
        defer allocator.free(encoded_tag);
        break :blk try allocator.print("{s}/repos/{s}/{s}/releases/tags/{s}", .{ api_base, owner, repo, encoded_tag });
    } else try allocator.print("{s}/repos/{s}/{s}/releases/latest", .{ api_base, owner, repo });
    defer allocator.free(url);

    var body_writer = std.Io.Writer.Allocating.init(allocator);
    errdefer body_writer.deinit();

    const result = try http.fetchWithAuthFallback(
        client,
        url,
        "application/vnd.github+json",
        auth_header,
        &body_writer,
    );

    if (result.status != .ok) {
        const err_body = body_writer.toOwnedSlice() catch null;
        defer if (err_body) |b| allocator.free(b);

        if (err_body) |b| {
            if (std.json.parseFromSlice(
                struct { message: []const u8, documentation_url: []const u8 = "" },
                allocator,
                b,
                .{ .ignore_unknown_fields = true },
            )) |parsed| {
                defer parsed.deinit();
                const msg = parsed.value.message;
                if (result.status == .forbidden or result.status == .too_many_requests) {
                    std.log.err("GitHub API: {s}", .{msg});
                    if (auth_header == null) {
                        std.log.err("hint: set GH_TOKEN for higher rate limits (5000/hr vs 60/hr)", .{});
                    }
                } else {
                    std.log.err("GitHub API HTTP {d}: {s}", .{ @backingInt(result.status), msg });
                }
            } else |_| {}
        }
        return error.GitHubApiError;
    }

    const body = try body_writer.toOwnedSlice();
    if (body.len == 0) {
        allocator.free(body);
        return error.EmptyResponse;
    }
    const parsed = try std.json.parseFromSlice(Release, allocator, body, .{ .ignore_unknown_fields = true });
    return .{ .parsed = parsed, .body = body, .allocator = allocator };
}

// ---------------------------------------------------------------------------
// Asset selection: platform-keyword scoring (`findBestAsset`).
// ---------------------------------------------------------------------------

/// Host C library family on Linux. Rust target triples encode this as the
/// `-gnu` / `-musl` suffix, and a glibc binary will not run on a musl host
/// (or vice versa). `null` means "don't let libc influence scoring".
pub const Libc = enum { gnu, musl };

pub const PlatformKeywords = struct {
    os: []const []const u8,
    arch: []const []const u8,
    /// Host libc on Linux; `null` on other platforms (and in tests that don't
    /// care), where it leaves scoring untouched.
    libc: ?Libc = null,
};

pub fn hostOsKeywords() []const []const u8 {
    return switch (builtin.target.os.tag) {
        .windows => &.{ "windows", "win" },
        .linux => &.{"linux"},
        .macos => &.{ "macos", "darwin", "osx" },
        else => &.{},
    };
}

pub fn hostArchKeywords() []const []const u8 {
    return switch (builtin.target.cpu.arch) {
        .x86_64 => &.{ "x86_64", "x64", "amd64" },
        .aarch64 => &.{ "aarch64", "arm64", "aarch_64" },
        .x86 => &.{ "x86", "i686", "i386" },
        .riscv64 => &.{ "riscv64gc", "riscv64" },
        else => &.{},
    };
}

fn compileTimeLinuxLibc() Libc {
    return if (std.mem.startsWith(u8, @tagName(builtin.target.abi), "musl")) .musl else .gnu;
}

const AssetLibcTag = enum(u2) {
    none = 0,
    gnu = 1,
    musl = 2,
    ambiguous = 3,
};

fn classifyAssetLibc(name: []const u8) AssetLibcTag {
    const has_musl = containsTokenIgnoreCase(name, "musl") or
        containsIgnoreCaseBounded(name, "musllinux") or
        containsIgnoreCaseBounded(name, "musleabi");
    const has_gnu = containsTokenIgnoreCase(name, "gnu") or
        containsIgnoreCaseBounded(name, "gnueabi") or
        containsIgnoreCaseBounded(name, "gnuabi") or
        containsIgnoreCaseBounded(name, "gnux32") or
        containsTokenIgnoreCase(name, "glibc") or
        containsTokenIgnoreCase(name, "manylinux");
    if (has_musl and has_gnu) return .ambiguous;
    if (has_musl) return .musl;
    if (has_gnu) return .gnu;
    return .none;
}

const LinuxLibcProbes = struct {
    has_standard_loader_table: bool = true,
    has_glibc_loader: bool = false,
    has_musl_loader: bool = false,
    userland_interp_libc: ?Libc = null,
    has_alpine_release: bool = false,
    compile_time_libc: Libc = .gnu,
};

fn resolveLinuxHostLibc(probes: LinuxLibcProbes) Libc {
    if (probes.has_glibc_loader and !probes.has_musl_loader) return .gnu;
    if (probes.has_musl_loader and !probes.has_glibc_loader) return .musl;
    if (probes.has_glibc_loader and probes.has_musl_loader) {
        if (probes.userland_interp_libc) |libc| return libc;
        return if (probes.has_alpine_release) .musl else .gnu;
    }
    // Neither standard FHS loader exists on disk (e.g. `FROM scratch`,
    // `distroless/static`, or NixOS without `nix-ld`): dynamic binaries linked
    // against `/lib*/ld-linux*` or `/lib/ld-musl*` cannot execute, so prefer
    // `.musl` to select static `-musl` builds when available.
    if (probes.has_standard_loader_table) return .musl;
    if (probes.userland_interp_libc) |libc| return libc;
    if (probes.has_alpine_release) return .musl;
    return probes.compile_time_libc;
}

fn linuxGlibcLoaderPaths(arch: std.Target.Cpu.Arch) []const []const u8 {
    return switch (arch) {
        .x86_64 => &.{
            "/lib64/ld-linux-x86-64.so.2",
            "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
            "/usr/lib64/ld-linux-x86-64.so.2",
            "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
        },
        .aarch64 => &.{
            "/lib/ld-linux-aarch64.so.1",
            "/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
            "/usr/lib/ld-linux-aarch64.so.1",
            "/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
        },
        .riscv64 => &.{
            "/lib/ld-linux-riscv64-lp64d.so.1",
            "/lib/riscv64-linux-gnu/ld-linux-riscv64-lp64d.so.1",
            "/usr/lib/ld-linux-riscv64-lp64d.so.1",
            "/usr/lib/riscv64-linux-gnu/ld-linux-riscv64-lp64d.so.1",
        },
        .x86 => &.{
            "/lib/ld-linux.so.2",
            "/lib/i386-linux-gnu/ld-linux.so.2",
            "/usr/lib/ld-linux.so.2",
            "/usr/lib/i386-linux-gnu/ld-linux.so.2",
        },
        else => &.{},
    };
}

fn linuxMuslLoaderPaths(arch: std.Target.Cpu.Arch) []const []const u8 {
    return switch (arch) {
        .x86_64 => &.{ "/lib/ld-musl-x86_64.so.1", "/usr/lib/ld-musl-x86_64.so.1" },
        .aarch64 => &.{ "/lib/ld-musl-aarch64.so.1", "/usr/lib/ld-musl-aarch64.so.1" },
        .riscv64 => &.{ "/lib/ld-musl-riscv64.so.1", "/usr/lib/ld-musl-riscv64.so.1" },
        .x86 => &.{ "/lib/ld-musl-i386.so.1", "/usr/lib/ld-musl-i386.so.1" },
        else => &.{},
    };
}

fn isGlibcCompatShimTarget(link_target: []const u8) bool {
    return containsIgnoreCase(link_target, "musl") or
        containsIgnoreCase(link_target, "gcompat");
}

fn hasNativeGlibcLoaderPath(io: Io, path: []const u8) bool {
    Dir.accessAbsolute(io, path, .{}) catch return false;
    var link_buf: [512]u8 = undefined;
    if (Dir.readLinkAbsolute(io, path, &link_buf)) |len| {
        if (isGlibcCompatShimTarget(link_buf[0..len])) return false;
    } else |_| {}
    return true;
}

fn pathExistsAbsolute(io: Io, path: []const u8) bool {
    Dir.accessAbsolute(io, path, .{}) catch return false;
    return true;
}

fn readElfInt(comptime T: type, bytes: []const u8, offset: usize, endian: std.builtin.Endian) ?T {
    const size = @sizeOf(T);
    const end = std.math.add(usize, offset, size) catch return null;
    if (end > bytes.len) return null;
    return std.mem.readInt(T, @ptrCast(bytes[offset..][0..size]), endian);
}

fn parseElfPtInterp(bytes: []const u8) ?[]const u8 {
    if (bytes.len < 52 or !std.mem.eql(u8, bytes[0..4], "\x7fELF")) return null;
    const ei_class = bytes[4];
    const endian: std.builtin.Endian = switch (bytes[5]) {
        1 => .little,
        2 => .big,
        else => return null,
    };

    const pt_interp: u32 = 3;
    switch (ei_class) {
        1 => {
            const phoff: usize = readElfInt(u32, bytes, 28, endian) orelse return null;
            const phentsize: usize = readElfInt(u16, bytes, 42, endian) orelse return null;
            const phnum: usize = readElfInt(u16, bytes, 44, endian) orelse return null;
            if (phentsize < 32) return null;
            const count = @min(phnum, 64);
            for (0..count) |idx| {
                const step = std.math.mul(usize, idx, phentsize) catch return null;
                const base = std.math.add(usize, phoff, step) catch return null;
                const p_type = readElfInt(u32, bytes, base, endian) orelse return null;
                if (p_type != pt_interp) continue;
                const interp_off: usize = readElfInt(u32, bytes, base + 4, endian) orelse return null;
                const filesz: usize = readElfInt(u32, bytes, base + 16, endian) orelse return null;
                if (filesz == 0) return null;
                const interp_end = std.math.add(usize, interp_off, filesz) catch return null;
                if (interp_end > bytes.len) return null;
                const interp = std.mem.sliceTo(bytes[interp_off..interp_end], 0);
                return if (interp.len > 0) interp else null;
            }
        },
        2 => {
            if (bytes.len < 64) return null;
            const phoff_u64 = readElfInt(u64, bytes, 32, endian) orelse return null;
            const phoff = std.math.cast(usize, phoff_u64) orelse return null;
            const phentsize: usize = readElfInt(u16, bytes, 54, endian) orelse return null;
            const phnum: usize = readElfInt(u16, bytes, 56, endian) orelse return null;
            if (phentsize < 56) return null;
            const count = @min(phnum, 64);
            for (0..count) |idx| {
                const step = std.math.mul(usize, idx, phentsize) catch return null;
                const base = std.math.add(usize, phoff, step) catch return null;
                const p_type = readElfInt(u32, bytes, base, endian) orelse return null;
                if (p_type != pt_interp) continue;
                const off_u64 = readElfInt(u64, bytes, base + 8, endian) orelse return null;
                const filesz_u64 = readElfInt(u64, bytes, base + 32, endian) orelse return null;
                const interp_off = std.math.cast(usize, off_u64) orelse return null;
                const filesz = std.math.cast(usize, filesz_u64) orelse return null;
                if (filesz == 0) return null;
                const interp_end = std.math.add(usize, interp_off, filesz) catch return null;
                if (interp_end > bytes.len) return null;
                const interp = std.mem.sliceTo(bytes[interp_off..interp_end], 0);
                return if (interp.len > 0) interp else null;
            }
        },
        else => return null,
    }
    return null;
}

fn classifyInterpreterLibc(interp: []const u8) ?Libc {
    if (containsIgnoreCase(interp, "musl")) return .musl;
    if (containsIgnoreCase(interp, "ld-linux") or
        containsIgnoreCase(interp, "glibc") or
        containsIgnoreCase(interp, "gnu") or
        std.mem.endsWith(u8, interp, "/ld.so.1"))
    {
        return .gnu;
    }
    return null;
}

fn readElfInterpreterLibc(io: Io, path: []const u8) ?Libc {
    var file = Dir.openFileAbsolute(io, path, .{}) catch return null;
    defer file.close(io);
    var read_buf: [4096]u8 = undefined;
    var file_reader = file.reader(io, &read_buf);
    var header_buf: [4096]u8 = undefined;
    const n = file_reader.interface.readSliceShort(&header_buf) catch return null;
    const interp = parseElfPtInterp(header_buf[0..n]) orelse return null;
    return classifyInterpreterLibc(interp);
}

fn detectLinuxUserlandLibc(io: Io) ?Libc {
    for ([_][]const u8{ "/usr/bin/env", "/bin/sh" }) |candidate| {
        if (readElfInterpreterLibc(io, candidate)) |libc| return libc;
    }
    return null;
}

fn detectHostLibcUncached(io: Io) Libc {
    const glibc_paths = linuxGlibcLoaderPaths(builtin.target.cpu.arch);
    const musl_paths = linuxMuslLoaderPaths(builtin.target.cpu.arch);
    const has_table = glibc_paths.len > 0 and musl_paths.len > 0;

    var has_glibc = false;
    for (glibc_paths) |p| {
        if (hasNativeGlibcLoaderPath(io, p)) {
            has_glibc = true;
            break;
        }
    }
    var has_musl = false;
    for (musl_paths) |p| {
        if (pathExistsAbsolute(io, p)) {
            has_musl = true;
            break;
        }
    }

    const need_tiebreak = (has_glibc and has_musl) or !has_table;
    return resolveLinuxHostLibc(.{
        .has_standard_loader_table = has_table,
        .has_glibc_loader = has_glibc,
        .has_musl_loader = has_musl,
        .userland_interp_libc = if (need_tiebreak) detectLinuxUserlandLibc(io) else null,
        .has_alpine_release = if (need_tiebreak) pathExistsAbsolute(io, "/etc/alpine-release") else false,
        .compile_time_libc = compileTimeLinuxLibc(),
    });
}

// 0 = uninitialized, 1 = gnu, 2 = musl.
var cached_linux_host_libc = std.atomic.Value(u8).init(0);

/// Detect the Linux host's native C library at runtime, memoized once per
/// process. Static `linux-*-musl` builds of `ghr` legitimately execute on
/// glibc hosts (e.g. `actions/setup` and portable installs), so compile-time
/// `builtin.target.abi` cannot be assumed to match the host userland.
/// Returns `null` on non-Linux hosts.
pub fn detectHostLibcCached(io: Io) ?Libc {
    if (builtin.target.os.tag != .linux) return null;
    return switch (cached_linux_host_libc.load(.acquire)) {
        1 => .gnu,
        2 => .musl,
        else => {
            const detected = detectHostLibcUncached(io);
            cached_linux_host_libc.store(switch (detected) {
                .gnu => 1,
                .musl => 2,
            }, .release);
            return detected;
        },
    };
}

/// Returns true only when `assets` has two or more viable installable
/// candidates for `plat_os` + `plat_arch` that span different libc buckets
/// (`none` / `gnu` / `musl` / `ambiguous`). Single-candidate, unmarked-only,
/// and single-libc releases return `false` so Linux asset selection skips the
/// filesystem loader probe completely.
pub fn needsLibcDisambiguation(
    assets: []const Asset,
    plat_os: []const []const u8,
    plat_arch: []const []const u8,
) bool {
    var viable_count: usize = 0;
    var seen_mask: u4 = 0;
    for (assets) |asset| {
        if (!isInstallableAsset(asset.name)) continue;
        if (isWrongPlatform(asset.name, plat_os)) continue;
        if (isForeignArch(asset.name, plat_arch)) continue;
        viable_count += 1;
        seen_mask |= @as(u4, 1) << @backingInt(classifyAssetLibc(asset.name));
        if (viable_count >= 2 and (seen_mask & (seen_mask - 1)) != 0) return true;
    }
    return false;
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len > haystack.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        var match = true;
        for (0..needle.len) |j| {
            if (std.ascii.toLower(haystack[i + j]) != std.ascii.toLower(needle[j])) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

/// Like containsIgnoreCase, but requires a left word-boundary: the character
/// preceding the match (if any) must not be an ASCII letter. This prevents
/// short keywords like "win" from matching inside unrelated words like
/// "darwin" (where the 'r' precedes 'win').
fn containsIgnoreCaseBounded(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0 or needle.len > haystack.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (i > 0 and std.ascii.isAlphabetic(haystack[i - 1])) continue;
        var match = true;
        for (0..needle.len) |j| {
            if (std.ascii.toLower(haystack[i + j]) != std.ascii.toLower(needle[j])) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

/// Like containsIgnoreCaseBounded, but requires word boundaries on both sides:
/// neither the character immediately before nor the character immediately after
/// the match may be an ASCII letter. Digits, '-', '_', and '.' count as
/// boundaries (so e.g. "glibc2.28" matches "glibc", while "gnuplot" does not
/// match "gnu" and "profiler" does not match "profile").
fn containsTokenIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0 or needle.len > haystack.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (i > 0 and std.ascii.isAlphabetic(haystack[i - 1])) continue;
        if (i + needle.len < haystack.len and std.ascii.isAlphabetic(haystack[i + needle.len])) continue;
        var match = true;
        for (0..needle.len) |j| {
            if (std.ascii.toLower(haystack[i + j]) != std.ascii.toLower(needle[j])) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

/// Like containsTokenIgnoreCase, but treats ASCII digits as part of the token
/// too so e.g. "linux-arm" matches "go1.23.0.linux-arm.tar.gz" without matching
/// "tool-linux-arm64.tar.gz".
fn containsAlnumTokenIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0 or needle.len > haystack.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (i > 0 and std.ascii.isAlphanumeric(haystack[i - 1])) continue;
        if (i + needle.len < haystack.len and std.ascii.isAlphanumeric(haystack[i + needle.len])) continue;
        var match = true;
        for (0..needle.len) |j| {
            if (std.ascii.toLower(haystack[i + j]) != std.ascii.toLower(needle[j])) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

/// Returns true if the asset looks installable: archives, Windows .exe, wasm
/// modules, or bare binaries (extensionless files common in Go/Rust releases).
fn isInstallableAsset(name: []const u8) bool {
    if (isSidecarAsset(name)) return false;
    if (isChecksumFile(name)) return false;
    if (isWasmAssetName(name)) return true;
    if (archive.detectFormat(name) != .unknown) return true;
    if (name.len >= 4 and std.ascii.eqlIgnoreCase(name[name.len - 4 ..], ".exe")) return true;
    const non_installable = [_][]const u8{
        ".json",   ".txt",    ".pub", ".sig",     ".asc", ".pem", ".md",
        ".sha256", ".sha512", ".md5", ".minisig", ".rpm", ".apk", ".msi",
        ".pkg",    ".dmg",    ".yml", ".yaml",    ".ghr",
    };
    for (non_installable) |ext| {
        if (std.mem.endsWith(u8, name, ext)) return false;
    }
    return true;
}

/// Compression preference rank for single-file WebAssembly release assets
/// (`.wasm.zst > .wasm.xz > .wasm.gz > .wasm`).
/// Returns `null` when `name` is not a recognised single-file wasm asset name.
pub fn wasmFormatRank(name: []const u8) ?u8 {
    if (std.mem.endsWith(u8, name, ".wasm.zst")) return 4;
    if (std.mem.endsWith(u8, name, ".wasm.xz")) return 3;
    if (std.mem.endsWith(u8, name, ".wasm.gz")) return 2;
    if (std.mem.endsWith(u8, name, ".wasm")) return 1;
    return null;
}

/// Format preference rank for WebAssembly release assets and archive bundles
/// that ship a companion `<asset.name>.ghr` manifest
/// (`.tar.zst`/`.tzst` > `.tar.xz`/`.txz` > `.tar.gz`/`.tgz` > `.zip` > `.wasm.zst` > `.wasm.xz` > `.wasm.gz` > `.wasm`).
pub fn wasmBundleFormatRank(name: []const u8) ?u8 {
    if (wasmFormatRank(name)) |rank| return rank;
    return switch (archive.detectFormat(name)) {
        .tar_zst => 8,
        .tar_xz => 7,
        .tar_gz => 6,
        .zip => 5,
        .wasm_gz, .wasm_xz, .wasm_zst, .deb, .unknown => null,
    };
}

/// Returns true if `name` is a single-file WebAssembly module installable by ghr
/// (`.wasm`, `.wasm.gz`, `.wasm.xz`, or `.wasm.zst`).
pub fn isWasmAssetName(name: []const u8) bool {
    return wasmFormatRank(name) != null;
}

/// Returns true if `name` is a WebAssembly release asset: either a single-file
/// `.wasm[.gz|.xz|.zst]` asset or an archive bundle accompanied by `<name>.ghr`.
pub fn isWasmReleaseAsset(assets: []const Asset, name: []const u8) bool {
    if (isWasmAssetName(name)) return true;
    if (wasmBundleFormatRank(name) == null) return false;
    return findGhrManifestAsset(assets, name) != null;
}

/// Strip any directory prefix and the trailing `.wasm[.gz|.xz|.zst]` suffix
/// from `name`, returning the module stem (e.g. `hello.wasm.zst` -> `hello`).
pub fn wasmAssetStem(name: []const u8) ?[]const u8 {
    var base = name;
    if (std.mem.lastIndexOfScalar(u8, base, '/')) |i| base = base[i + 1 ..];
    if (std.mem.lastIndexOfScalar(u8, base, '\\')) |i| base = base[i + 1 ..];
    const suffixes = [_][]const u8{ ".wasm.zst", ".wasm.xz", ".wasm.gz", ".wasm" };
    for (suffixes) |suffix| {
        if (std.mem.endsWith(u8, base, suffix)) {
            return base[0 .. base.len - suffix.len];
        }
    }
    return null;
}

/// Strip any directory prefix and the trailing wasm or archive suffix from
/// `name`, returning the module/bundle stem (e.g. `wazig.tar.zst` or
/// `wazig.tzst` -> `wazig`, `hello.wasm.zst` -> `hello`).
pub fn wasmBundleStem(name: []const u8) ?[]const u8 {
    if (wasmAssetStem(name)) |stem| return stem;
    var base = name;
    if (std.mem.lastIndexOfScalar(u8, base, '/')) |i| base = base[i + 1 ..];
    if (std.mem.lastIndexOfScalar(u8, base, '\\')) |i| base = base[i + 1 ..];
    return archive.stripBundleArchiveSuffix(base);
}

/// Find the companion `<asset_name>.ghr` manifest asset for a wasm asset or
/// archive bundle (e.g. `hello.wasm.ghr` for `hello.wasm`, `hello.wasm.zst.ghr`
/// for `hello.wasm.zst`, `wazig.tar.zst.ghr` for `wazig.tar.zst`).
/// Returns `null` when the release does not publish an exact `<asset_name>.ghr`.
pub fn findGhrManifestAsset(assets: []const Asset, wasm_name: []const u8) ?Asset {
    const stem = wasmBundleStem(wasm_name) orelse return null;
    if (stem.len == 0) return null;
    var buf: [512]u8 = undefined;
    const want = std.fmt.bufPrint(&buf, "{s}.ghr", .{wasm_name}) catch return null;
    for (assets) |a| {
        if (std.mem.eql(u8, a.name, want)) return a;
    }
    return null;
}

/// Collect every wasm module or archive bundle that ships a companion
/// `<asset.name>.ghr` manifest, deduplicating by stem with preference
/// `.tar.zst`/`.tzst` > `.tar.xz`/`.txz` > `.tar.gz`/`.tgz` > `.zip` > `.wasm.zst` > `.wasm.xz` > `.wasm.gz` > `.wasm`
/// (breaking equal-rank ties via `tieBreakPrefers`).
/// A bare `ghr install owner/repo` (no file filter) installs all of these so
/// a release shipping several wasm tools (e.g. `wazig` and `wazigl`, or
/// `petstore` and `petstore-test`) brings in every one. The returned slice
/// preserves the first-seen stem order and is allocator-owned — the caller
/// must free it.
pub fn wasmModulesWithManifest(
    allocator: std.mem.Allocator,
    assets: []const Asset,
) ![]const Asset {
    var list: std.ArrayListUnmanaged(Asset) = .empty;
    errdefer list.deinit(allocator);
    for (assets) |a| {
        const rank = wasmBundleFormatRank(a.name) orelse continue;
        const stem = wasmBundleStem(a.name) orelse continue;
        if (stem.len == 0) continue;
        if (findGhrManifestAsset(assets, a.name) == null) continue;

        var existing_idx: ?usize = null;
        for (list.items, 0..) |existing, idx| {
            const existing_stem = wasmBundleStem(existing.name) orelse continue;
            if (std.mem.eql(u8, existing_stem, stem)) {
                existing_idx = idx;
                break;
            }
        }
        if (existing_idx) |idx| {
            const existing_rank = wasmBundleFormatRank(list.items[idx].name) orelse 0;
            if (rank > existing_rank or
                (rank == existing_rank and tieBreakPrefers(a.name, list.items[idx].name)))
            {
                list.items[idx] = a;
            }
        } else {
            try list.append(allocator, a);
        }
    }
    return list.toOwnedSlice(allocator);
}

/// The wasm modules a bare `owner/repo` source starts from (see
/// `selectDefaultAssets`): the one named after the repository when there is one,
/// otherwise every module that ships a manifest. The returned slice is
/// allocator-owned.
fn defaultWasmModules(
    allocator: std.mem.Allocator,
    assets: []const Asset,
    repo: []const u8,
) ![]const Asset {
    const modules = try wasmModulesWithManifest(allocator, assets);
    if (modules.len < 2) return modules;
    for (modules) |module| {
        const stem = wasmBundleStem(module.name) orelse continue;
        if (!std.ascii.eqlIgnoreCase(stem, repo)) continue;
        defer allocator.free(modules);
        return allocator.dupe(Asset, &.{module});
    }
    return modules;
}

const BuildOs = enum { linux, macos, windows, other };
const BuildArch = enum { x86_64, aarch64, x86, riscv64, other, any };

/// What a word in an asset name says about the build.
const PlatformWord = struct {
    text: []const u8,
    os: ?BuildOs = null,
    arch: ?BuildArch = null,
    libc: ?Libc = null,
    /// `arch` is only a word size, which an explicit architecture overrides:
    /// `win32-x64` is x86_64.
    weak_arch: bool = false,
};

/// Words that end the tool name in an asset name such as
/// `wazigl-aarch64-macos-1.0.0.tar.zst`. `arch_tokens` adds the architectures
/// that are not listed here.
const platform_words = [_]PlatformWord{
    .{ .text = "linux", .os = .linux },
    .{ .text = "darwin", .os = .macos },
    .{ .text = "macos", .os = .macos },
    .{ .text = "macosx", .os = .macos },
    .{ .text = "osx", .os = .macos },
    .{ .text = "mac", .os = .macos },
    .{ .text = "apple", .os = .macos },
    .{ .text = "windows", .os = .windows },
    .{ .text = "win", .os = .windows },
    .{ .text = "msvc", .os = .windows },
    .{ .text = "freebsd", .os = .other },
    .{ .text = "netbsd", .os = .other },
    .{ .text = "openbsd", .os = .other },
    .{ .text = "dragonfly", .os = .other },
    .{ .text = "solaris", .os = .other },
    .{ .text = "sunos", .os = .other },
    .{ .text = "illumos", .os = .other },
    .{ .text = "aix", .os = .other },
    .{ .text = "haiku", .os = .other },
    .{ .text = "plan9", .os = .other },
    .{ .text = "android", .os = .other },
    .{ .text = "ios", .os = .other },
    .{ .text = "wasi", .os = .other },
    .{ .text = "emscripten", .os = .other },
    .{ .text = "x86_64", .arch = .x86_64 },
    .{ .text = "x86-64", .arch = .x86_64 },
    .{ .text = "x86.64", .arch = .x86_64 },
    .{ .text = "x64", .arch = .x86_64 },
    .{ .text = "amd64", .arch = .x86_64 },
    .{ .text = "aarch64", .arch = .aarch64 },
    .{ .text = "arm64", .arch = .aarch64 },
    .{ .text = "aarch_64", .arch = .aarch64 },
    .{ .text = "x86", .arch = .x86 },
    .{ .text = "x86_32", .arch = .x86 },
    .{ .text = "i386", .arch = .x86 },
    .{ .text = "i586", .arch = .x86 },
    .{ .text = "i686", .arch = .x86 },
    .{ .text = "386", .arch = .x86 },
    .{ .text = "ia32", .arch = .x86 },
    .{ .text = "arm", .arch = .other },
    .{ .text = "riscv64gc", .arch = .riscv64 },
    .{ .text = "riscv64", .arch = .riscv64 },
    .{ .text = "wasm32", .arch = .other },
    .{ .text = "wasm64", .arch = .other },
    .{ .text = "universal", .arch = .any },
    .{ .text = "universal2", .arch = .any },
    .{ .text = "noarch", .arch = .any },
    .{ .text = "all", .arch = .any },
    .{ .text = "64bit", .arch = .x86_64, .weak_arch = true },
    .{ .text = "64-bit", .arch = .x86_64, .weak_arch = true },
    .{ .text = "32bit", .arch = .x86, .weak_arch = true },
    .{ .text = "32-bit", .arch = .x86, .weak_arch = true },
    .{ .text = "linux64", .os = .linux, .arch = .x86_64, .weak_arch = true },
    .{ .text = "linux32", .os = .linux, .arch = .x86, .weak_arch = true },
    .{ .text = "macos64", .os = .macos, .arch = .x86_64, .weak_arch = true },
    .{ .text = "osx64", .os = .macos, .arch = .x86_64, .weak_arch = true },
    .{ .text = "win64", .os = .windows, .arch = .x86_64, .weak_arch = true },
    .{ .text = "win32", .os = .windows, .arch = .x86, .weak_arch = true },
    .{ .text = "gnu", .libc = .gnu },
    .{ .text = "glibc", .libc = .gnu },
    .{ .text = "gnueabi", .arch = .other, .libc = .gnu },
    .{ .text = "gnueabihf", .arch = .other, .libc = .gnu },
    .{ .text = "manylinux", .libc = .gnu },
    .{ .text = "musl", .libc = .musl },
    .{ .text = "musleabi", .arch = .other, .libc = .musl },
    .{ .text = "musleabihf", .arch = .other, .libc = .musl },
    .{ .text = "musllinux", .libc = .musl },
    .{ .text = "unknown" },
    .{ .text = "pc" },
};

/// The longest platform word that `text` starts with. It must not be the
/// beginning of a longer word, but digits may follow, as in `macos14`.
fn platformWord(text: []const u8) ?PlatformWord {
    var longest: ?PlatformWord = null;
    for (platform_words) |word| {
        if (beginsWithWord(text, word.text) and word.text.len > longestLen(longest)) longest = word;
    }
    for (arch_tokens) |token| {
        if (beginsWithWord(text, token) and token.len > longestLen(longest)) longest = .{ .text = token, .arch = .other };
    }
    return longest;
}

fn longestLen(word: ?PlatformWord) usize {
    return if (word) |w| w.text.len else 0;
}

fn beginsWithWord(text: []const u8, word: []const u8) bool {
    if (!std.ascii.startsWithIgnoreCase(text, word)) return false;
    return text.len == word.len or !std.ascii.isAlphabetic(text[word.len]);
}

/// True when `text` starts with a version such as `1.2.3`, `v2`, or `20260101`.
/// A digit that begins a word (`1password`, `3d`) is not a version.
fn startsWithVersion(text: []const u8) bool {
    var i: usize = if (text.len > 0 and std.ascii.toLower(text[0]) == 'v') 1 else 0;
    const digits = i;
    while (i < text.len and std.ascii.isDigit(text[i])) i += 1;
    if (i == digits) return false;
    return i == text.len or !std.ascii.isAlphabetic(text[i]);
}

/// `asset_name` without its archive, executable, package, or wasm suffix.
fn assetStem(asset_name: []const u8) []const u8 {
    if (wasmBundleStem(asset_name)) |stem| return stem;
    for ([_][]const u8{ ".exe", ".deb", ".appimage" }) |suffix| {
        if (std.ascii.endsWithIgnoreCase(asset_name, suffix)) return asset_name[0 .. asset_name.len - suffix.len];
    }
    return asset_name;
}

/// The tool an asset contains: its name without the archive, `.exe`, or wasm
/// suffix, cut before the first platform or version token. For example
/// `wazigl-aarch64-macos-1.0.0-beta.1.tar.zst` -> `wazigl`, `wazig.tar.zst` ->
/// `wazig`, and `petstore-test.wasm` -> `petstore-test`.
pub fn assetToolName(asset_name: []const u8) []const u8 {
    const stem = assetStem(asset_name);
    for (stem, 0..) |c, i| {
        if (i == 0) continue;
        const rest = stem[i + 1 ..];
        switch (c) {
            '-', '_' => if (platformWord(rest) != null or startsWithVersion(rest)) return stem[0..i],
            '.' => if (platformWord(rest) != null) return stem[0..i],
            else => {},
        }
    }
    return stem;
}

/// True when `selector` could name a tool rather than one specific asset, so
/// the asset it selects may depend on the host platform.
pub fn mayNameTool(selector: []const u8) bool {
    return std.mem.eql(u8, assetToolName(selector), selector);
}

/// Markers in asset names that indicate non-primary variants (libraries,
/// source tarballs, minimal/debug builds, plugins, distro-specific static
/// bundles) which should be deprioritized when a plain binary archive is
/// also available.
fn nonPrimaryPenalty(name: []const u8) u32 {
    const strong = [_][]const u8{
        "c-api",   "capi",     "headers",  "sdk",
        "dev",     "lib-only", "src",      "source",
        "sources", "sbom",     "checksum", "checksums",
        "debug",   "dbg",      "symbols",
    };
    const medium = [_][]const u8{
        "plugin", "plugins",    "wasi_nn", "wasi-nn",
        "ffmpeg", "tensorflow", "image",   "opencvmini",
    };
    const soft = [_][]const u8{
        "static", "min", "minimal",
    };
    const soft_tokens = [_][]const u8{
        "profile", "baseline",
    };
    var penalty: u32 = 0;
    for (strong) |m| if (containsIgnoreCaseBounded(name, m)) {
        penalty += 5;
    };
    for (medium) |m| if (containsIgnoreCaseBounded(name, m)) {
        penalty += 3;
    };
    for (soft) |m| if (containsIgnoreCaseBounded(name, m)) {
        penalty += 1;
    };
    for (soft_tokens) |m| if (containsTokenIgnoreCase(name, m)) {
        penalty += 1;
    };
    return penalty;
}

/// Returns true if the asset name targets a platform that is clearly not
/// the host. Used to filter out obviously-wrong candidates (e.g.
/// `linux-android`, `wasm32-wasi`, or `darwin` on a Linux host) before
/// ranking. If filtering removes everything, the caller falls back to the
/// unfiltered set.
fn isWrongPlatform(name: []const u8, plat_os: []const []const u8) bool {
    const always_wrong = [_][]const u8{
        "linux-android", "android",
        "ios",           "tvos",
        "watchos",       "wasi",
        "wasm32",        "wasm64",
        "emscripten",
    };
    for (always_wrong) |t| {
        if (containsIgnoreCaseBounded(name, t)) return true;
    }
    for (plat_os) |k| {
        if (containsIgnoreCaseBounded(name, k)) return false;
    }
    const foreign = [_][]const u8{
        "windows", "win",     "win32",   "win64",   "mingw",
        "linux",   "darwin",  "macos",   "osx",     "freebsd",
        "netbsd",  "openbsd", "solaris", "illumos",
    };
    for (foreign) |t| {
        var is_host = false;
        for (plat_os) |k| {
            if (std.ascii.eqlIgnoreCase(k, t)) {
                is_host = true;
                break;
            }
        }
        if (is_host) continue;
        if (containsIgnoreCaseBounded(name, t)) return true;
    }
    return false;
}

const arch_tokens = [_][]const u8{
    "x86_64",    "x64",       "amd64",
    "aarch64",   "arm64",     "armv7l",
    "armv7",     "armv6",     "armv5",
    "armhf",     "armel",     "i386",
    "i586",      "i686",      "x86",
    "riscv64",   "riscv32",   "powerpc64le",
    "powerpc64", "powerpc",   "ppc64le",
    "ppc64",     "s390x",     "s390",
    "mips64el",  "mips64",    "mipsel",
    "mips",      "loongarch", "loong64",
    "sparc64",   "sparcv9",   "sparc",
    "m68k",      "aarch_64",  "ppcle_64",
};

/// Returns true if the asset name targets a CPU architecture that is
/// clearly not the host. Used to reject `linux-amd64` on aarch64 hosts
/// (and vice versa) so that a foreign-arch asset doesn't win on the
/// strength of an OS keyword match alone.
///
/// The check is deliberately conservative: it only rejects when the
/// name contains a foreign-arch token AND no host-arch token. That
/// preserves names that mention both arches (e.g. cross-arch bundles)
/// and is a no-op on hosts whose arch isn't in the supported set
/// (`plat_arch` empty).
pub fn isForeignArch(name: []const u8, plat_arch: []const []const u8) bool {
    if (plat_arch.len == 0) return false;
    // Exact alphanumeric-bounded 32-bit ARM triples/tags (must not prefix-match
    // "arm64", which is why digits are treated as part of the token here).
    const arm32_exact = [_][]const u8{
        "arm-unknown", "arm-linux", "linux-arm",
        "gnueabi",     "gnueabihf", "musleabi",
        "musleabihf",
    };
    for (plat_arch) |k| {
        if (containsIgnoreCaseBounded(name, k)) return false;
    }
    for (arch_tokens) |t| {
        var is_host = false;
        for (plat_arch) |k| {
            if (std.ascii.eqlIgnoreCase(k, t)) {
                is_host = true;
                break;
            }
        }
        if (is_host) continue;
        if (containsIgnoreCaseBounded(name, t)) return true;
    }
    var host_is_arm32 = false;
    for (plat_arch) |k| {
        if (std.ascii.eqlIgnoreCase(k, "arm") or
            std.ascii.eqlIgnoreCase(k, "armv7") or
            std.ascii.eqlIgnoreCase(k, "armv7l") or
            std.ascii.eqlIgnoreCase(k, "armv6"))
        {
            host_is_arm32 = true;
            break;
        }
    }
    if (!host_is_arm32) {
        for (arm32_exact) |t| {
            if (containsAlnumTokenIgnoreCase(name, t)) return true;
        }
    }
    return false;
}

/// Returns true if `name` contains a token for the host architecture. Used
/// alongside `isForeignArch` to resolve duplicate-executable collisions that
/// arise when an archive bundles the same binary for several architectures
/// under arch-named directories (see install.zig).
pub fn hasHostArch(name: []const u8, plat_arch: []const []const u8) bool {
    for (plat_arch) |k| {
        if (containsIgnoreCaseBounded(name, k)) return true;
    }
    return false;
}

const linux_distros = [_][]const u8{
    "ubuntu", "debian", "alpine", "fedora", "centos", "rhel", "suse",
};

/// On Linux hosts, prefer portable glibc/musl triples over distro-tagged
/// variants without rewarding an explicit opposite-libc triple.
fn linuxPortabilityBonus(name: []const u8, plat: PlatformKeywords) i32 {
    var is_linux_host = false;
    for (plat.os) |k| {
        if (std.ascii.eqlIgnoreCase(k, "linux")) {
            is_linux_host = true;
            break;
        }
    }
    if (!is_linux_host) return 0;
    var s: i32 = 0;
    const gnu_generic = [_][]const u8{
        "manylinux",
        "unknown-linux-gnu",
        "linux-gnu",
    };
    const musl_generic = [_][]const u8{
        "musllinux",
        "unknown-linux-musl",
        "linux-musl",
    };
    if (plat.libc == null or plat.libc.? == .gnu) {
        for (gnu_generic) |t| {
            if (containsIgnoreCaseBounded(name, t)) {
                s += 2;
                break;
            }
        }
    }
    if (s == 0 and (plat.libc == null or plat.libc.? == .musl)) {
        for (musl_generic) |t| {
            if (containsIgnoreCaseBounded(name, t)) {
                s += 2;
                break;
            }
        }
    }
    for (linux_distros) |t| {
        if (containsIgnoreCaseBounded(name, t)) {
            s -= 1;
            break;
        }
    }
    return s;
}

/// Bonus for portable archive formats over bare binaries, and mild penalty for
/// distro-specific `.deb` packages so portable tarballs/zips (including static
/// `-musl` builds on glibc hosts) always win when both are published.
fn archiveFormatBonus(name: []const u8) i32 {
    return switch (archive.detectFormat(name)) {
        .zip, .tar_gz, .tar_xz, .tar_zst => 1,
        .deb => -2,
        .wasm_gz, .wasm_xz, .wasm_zst, .unknown => 0,
    };
}

/// On Linux, reward assets matching the host's C library (`+3`), leave unmarked
/// assets neutral (`0`), and apply a mild penalty (`-2`) when an asset
/// explicitly names the opposite libc. Keeping unmarked assets at `0` while
/// softly penalizing explicit opposite-libc builds ensures releases that omit a
/// `-gnu` suffix on glibc builds (such as `oven-sh/bun` and `cataggar/ghr`)
/// prefer the plain glibc build on glibc hosts and the `-musl` build on musl
/// hosts, while single-libc releases (such as musl-only static tools on glibc
/// hosts) stay well above `0` and remain installable.
fn libcBonus(name: []const u8, libc: ?Libc) i32 {
    const want = libc orelse return 0;
    return switch (classifyAssetLibc(name)) {
        .none, .ambiguous => 0,
        .gnu => switch (want) {
            .gnu => 3,
            .musl => -2,
        },
        .musl => switch (want) {
            .musl => 3,
            .gnu => -2,
        },
    };
}

const names_64_bit = [_][]const u8{ "64bit", "64-bit", "win64", "linux64", "macos64", "osx64" };
const names_32_bit = [_][]const u8{ "32bit", "32-bit", "win32", "linux32" };

fn containsAnyBounded(name: []const u8, words: []const []const u8) bool {
    for (words) |word| if (containsIgnoreCaseBounded(name, word)) return true;
    return false;
}

fn namesHost(plat_keywords: []const []const u8, keyword: []const u8) bool {
    for (plat_keywords) |k| if (std.ascii.eqlIgnoreCase(k, keyword)) return true;
    return false;
}

/// On x86 hosts, rank names such as `Linux-64bit` and `win32` that give only a
/// word size. `win32` can also mean any Windows, so it stays selectable.
fn wordSizeBonus(name: []const u8, plat: PlatformKeywords) i32 {
    const prefers_64 = namesHost(plat.arch, "x86_64");
    if (!prefers_64 and !namesHost(plat.arch, "i386")) return 0;
    if (containsAnyBounded(name, plat.arch)) return 0;
    if (containsAnyBounded(name, &names_64_bit)) return if (prefers_64) 2 else -2;
    if (containsAnyBounded(name, &names_32_bit)) return if (prefers_64) -2 else 2;
    return 0;
}

/// Tie-break: prefer shorter, then lexicographically smaller. Returns true
/// if `a` should beat `b`.
fn tieBreakPrefers(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return a.len < b.len;
    return std.mem.order(u8, a, b) == .lt;
}

fn scoreAsset(name: []const u8, plat: PlatformKeywords) i32 {
    var score: i32 = 0;
    for (plat.os) |kw| {
        if (containsIgnoreCaseBounded(name, kw)) {
            score += 10;
            break;
        }
    }
    for (plat.arch) |kw| {
        if (containsIgnoreCaseBounded(name, kw)) {
            score += 8;
            break;
        }
    }
    score -= @as(i32, @intCast(nonPrimaryPenalty(name)));
    score += linuxPortabilityBonus(name, plat);
    score += libcBonus(name, plat.libc);
    score += wordSizeBonus(name, plat);
    score += archiveFormatBonus(name);
    // wasm modules are platform-independent; give them a positive score so a
    // release that ships only a `.wasm` (plus sidecars) selects it, and prefer
    // compressed variants (.wasm.zst > .wasm.xz > .wasm.gz > .wasm).
    if (wasmFormatRank(name)) |rank| score += 4 + @as(i32, rank);
    return score;
}

fn selectBestByScore(assets: []const Asset, plat: PlatformKeywords) ?Asset {
    var best: ?Asset = null;
    var best_score: i32 = std.math.minInt(i32);
    for (assets) |asset| {
        if (!isInstallableAsset(asset.name)) continue;
        if (isWrongPlatform(asset.name, plat.os)) continue;
        if (isForeignArch(asset.name, plat.arch)) continue;
        const score = scoreAsset(asset.name, plat);
        if (best == null or score > best_score or
            (score == best_score and tieBreakPrefers(asset.name, best.?.name)))
        {
            best_score = score;
            best = asset;
        }
    }
    return best;
}

pub fn findBestAssetForKeywords(assets: []const Asset, plat: PlatformKeywords) !Asset {
    if (selectBestByScore(assets, plat)) |b| {
        if (scoreAsset(b.name, plat) > 0) return b;
    }
    var count: u32 = 0;
    var single: ?Asset = null;
    for (assets) |asset| {
        if (!isInstallableAsset(asset.name)) continue;
        if (isWrongPlatform(asset.name, plat.os)) continue;
        if (isForeignArch(asset.name, plat.arch)) continue;
        count += 1;
        single = asset;
    }
    if (count == 1) return single.?;
    return error.NoMatchingAsset;
}

/// The host platform, with its libc filled in only when `assets` needs it.
fn hostPlatform(io: Io, assets: []const Asset) PlatformKeywords {
    const os = hostOsKeywords();
    const arch = hostArchKeywords();
    return .{
        .os = os,
        .arch = arch,
        .libc = if (builtin.target.os.tag == .linux and needsLibcDisambiguation(assets, os, arch))
            detectHostLibcCached(io)
        else
            null,
    };
}

pub fn findBestAsset(io: Io, assets: []const Asset) !Asset {
    return findBestAssetForKeywords(assets, hostPlatform(io, assets));
}

/// What a bare `owner/repo` source selects. Slices are allocator-owned; free them
/// with `deinit`.
pub const DefaultAssets = union(enum) {
    /// See `defaultWasmModules`. Never empty.
    modules: []const Asset,
    /// The platform pick of a release without wasm modules (see `findBestAsset`).
    pick: Asset,
    /// The platform's build of the tool named after the repository, preferred over
    /// modules or a platform pick with other names.
    build: Asset,
    /// The builds of that tool, none of which suits the platform.
    no_platform_build: []const Asset,
    none,

    pub fn deinit(self: DefaultAssets, allocator: std.mem.Allocator) void {
        switch (self) {
            .pick, .build, .none => {},
            .modules, .no_platform_build => |list| allocator.free(list),
        }
    }

    fn isNamedAfter(self: DefaultAssets, repo: []const u8) bool {
        return switch (self) {
            .modules => |modules| for (modules) |module| {
                if (assetIsNamedAfter(module.name, repo)) break true;
            } else false,
            .pick, .build => |a| assetIsNamedAfter(a.name, repo),
            .no_platform_build, .none => false,
        };
    }
};

/// Resolve a bare `owner/repo` source for this host. It prefers the tool named
/// after the repository, whatever kind of build that is. Other assets are selected
/// only when none has that name, or when it is uncertain which one to use.
pub fn selectDefaultAssets(
    allocator: std.mem.Allocator,
    io: Io,
    assets: []const Asset,
    repo: []const u8,
) !DefaultAssets {
    const usual = try usualDefault(allocator, assets, repo, hostPlatform(io, assets));
    if (usual.isNamedAfter(repo)) return usual;
    return preferRepoBuild(allocator, assets, repo, usual, namedToolPlatform(io));
}

/// The default when no other asset is named after the repository: the wasm
/// modules, else the platform pick.
fn usualDefault(
    allocator: std.mem.Allocator,
    assets: []const Asset,
    repo: []const u8,
    plat: PlatformKeywords,
) !DefaultAssets {
    const modules = try defaultWasmModules(allocator, assets, repo);
    if (modules.len > 0) return .{ .modules = modules };
    allocator.free(modules);
    const pick = findBestAssetForKeywords(assets, plat) catch |err| switch (err) {
        error.NoMatchingAsset => return .none,
    };
    return .{ .pick = pick };
}

/// Replace `usual`, which has another name, with the build named after the
/// repository. Takes ownership of `usual`.
fn preferRepoBuild(
    allocator: std.mem.Allocator,
    assets: []const Asset,
    repo: []const u8,
    usual: DefaultAssets,
    plat: PlatformKeywords,
) !DefaultAssets {
    var keep_usual = false;
    defer if (!keep_usual) usual.deinit(allocator);
    // Not `selectAssetByName`: it takes the only asset that matches the name even
    // when that is another platform's build.
    const matches = try assetsContaining(allocator, assets, repo);
    const named = try selectToolForKeywords(allocator, assets, matches, repo, plat);
    switch (named) {
        .tool => |a| return .{ .build = a },
        .no_platform_build => |builds| {
            // `eza.exe_x86_64-pc-windows-gnu.zip` is also eza, in another spelling.
            if (usual != .pick or !mayBeNamedAfter(usual.pick.name, repo)) return .{ .no_platform_build = builds };
        },
        .asset, .none, .ambiguous => {},
    }
    named.deinit(allocator);
    keep_usual = true;
    return usual;
}

/// True when the asset contains the tool named after the repository. A version may
/// follow the name directly, as in `tinygo0.45.0.linux-amd64.tar.gz`.
fn assetIsNamedAfter(asset_name: []const u8, repo: []const u8) bool {
    if (afterName(assetStem(asset_name), repo)) |rest| if (rest.len == 0) return true;
    const rest = afterName(assetToolName(asset_name), repo) orelse return false;
    return rest.len == 0 or startsWithVersion(rest);
}

/// True when the asset's name begins with the repository's name as a whole word,
/// so `csv2json` does not begin with `csv`.
fn mayBeNamedAfter(asset_name: []const u8, repo: []const u8) bool {
    const rest = afterName(asset_name, repo) orelse return false;
    return rest.len == 0 or !std.ascii.isAlphanumeric(rest[0]) or startsWithVersion(rest);
}

/// The rest of `text` after `name`, or null when it does not begin with that name.
/// Case and the choice of separator do not matter, so `Rancher.Desktop-1.25.0`
/// begins with `rancher-desktop`.
fn afterName(text: []const u8, name: []const u8) ?[]const u8 {
    if (text.len < name.len) return null;
    for (text[0..name.len], name) |a, b| {
        const both_separate = std.mem.indexOfScalar(u8, "-_.", a) != null and std.mem.indexOfScalar(u8, "-_.", b) != null;
        if (!both_separate and std.ascii.toLower(a) != std.ascii.toLower(b)) return null;
    }
    return text[name.len..];
}

/// Resolve the asset `ghr download owner/repo` fetches: what a bare install
/// would select when that is one asset, else the platform pick.
pub fn selectDefaultDownload(
    allocator: std.mem.Allocator,
    io: Io,
    assets: []const Asset,
    repo: []const u8,
) !NamedAsset {
    switch (try selectDefaultAssets(allocator, io, assets, repo)) {
        .pick => |a| return .{ .asset = a },
        .build => |a| return .{ .tool = a },
        .no_platform_build => |builds| return .{ .no_platform_build = builds },
        .none => return error.NoMatchingAsset,
        .modules => |modules| {
            defer allocator.free(modules);
            return .{ .asset = if (modules.len == 1) modules[0] else try findBestAsset(io, assets) };
        },
    }
}

/// Re-exported so install.zig can keep listing only installable assets in
/// its "no executables" / "no matching asset" diagnostics.
pub fn isInstallableAssetName(name: []const u8) bool {
    return isInstallableAsset(name);
}

// ---------------------------------------------------------------------------
// SHA256 download verification (Phase 1 of issue #50).
// ---------------------------------------------------------------------------

const Sha256 = std.crypto.hash.sha2.Sha256;
const Sha512 = std.crypto.hash.sha2.Sha512;

/// Outcome of running the verification step for a downloaded asset.
pub const VerifyOutcome = enum {
    /// A SHA256 checksum file was found and its hash matched the download.
    sha256_verified,
    /// The asset's GitHub-published `digest` field (a SHA-256 GitHub
    /// computes at upload time, added 2025-06-03) matched the download.
    /// No extra network request — the digest arrives inline in the
    /// release JSON. Same trust root as a CI-generated `.sha256` sidecar:
    /// it attests integrity, not independent provenance.
    github_digest_verified,
    /// A `<asset>.minisig` sidecar was found and the caller-supplied
    /// minisign public key verified both the artifact and trusted-comment
    /// signatures.
    minisign_verified,
    /// An embedded Authenticode signature on the downloaded PE (or on a
    /// PE inside a downloaded `.zip`) verified against an embedded MS /
    /// commercial CA trust root, with a valid RFC 3161 timestamp.
    authenticode_verified,
    /// A sigstore bundle was found and verification (chain, signature, Rekor
    /// SET) succeeded. This implies SHA256 verification too — the bundle's
    /// `messageDigest` is checked against the cached file.
    sigstore_verified,
    /// A GitHub-native artifact attestation was found through the API for
    /// the downloaded file's SHA-256 and verified against GitHub's trust
    /// material and repository policy. Ranked above `sigstore_verified`
    /// because the digest is bound by GitHub rather than by a sidecar the
    /// release author uploaded alongside the asset.
    github_attestation_verified,
    /// No verification material was published for this release.
    no_verification,
    /// User passed --skip-verify.
    skipped,
};

/// Strength ordering used to pick which successful verification to report
/// and record. Both the download and install pipelines rank through this
/// helper so the documented precedence
/// (`github-attestation > sigstore > minisign > authenticode > checksum`)
/// holds identically in each, rather than emerging from the order in
/// which verifiers happen to run.
pub fn outcomeRank(outcome: VerifyOutcome) u8 {
    return switch (outcome) {
        .github_attestation_verified => 6,
        .sigstore_verified => 5,
        .minisign_verified => 4,
        .authenticode_verified => 3,
        .sha256_verified => 2,
        .github_digest_verified => 1,
        .no_verification, .skipped => 0,
    };
}

/// Strongest of `outcomes`, or `.no_verification` when none succeeded.
pub fn strongestOutcome(outcomes: []const VerifyOutcome) VerifyOutcome {
    var best: VerifyOutcome = .no_verification;
    for (outcomes) |outcome| {
        if (outcomeRank(outcome) > outcomeRank(best)) best = outcome;
    }
    return best;
}

/// Stable identifier recorded in `ghr.json` for a successful outcome, or
/// null when nothing verified.
pub fn outcomeLabel(outcome: VerifyOutcome) ?[]const u8 {
    return switch (outcome) {
        .github_attestation_verified => "github-attestation",
        .sigstore_verified => "sigstore",
        .minisign_verified => "minisign",
        .authenticode_verified => "authenticode",
        .sha256_verified => "checksum",
        .github_digest_verified => "github-digest",
        .no_verification => null,
        .skipped => "skipped",
    };
}

/// Decode a single ASCII hex character into 0..15. Returns null on invalid input.
fn hexNibble(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => null,
    };
}

/// Returns true if `s` is exactly `len` ASCII hex characters.
fn isHexOfLen(s: []const u8, len: usize) bool {
    if (s.len != len) return false;
    for (s) |c| {
        if (hexNibble(c) == null) return false;
    }
    return true;
}

/// Returns true if `s` is exactly 64 ASCII hex characters.
fn isHex64(s: []const u8) bool {
    return isHexOfLen(s, 64);
}

/// Lowercase ASCII-hex equality. Both sides must already be 64 chars.
fn hexEqIgnoreCase(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| {
        if (std.ascii.toLower(x) != std.ascii.toLower(y)) return false;
    }
    return true;
}

/// Format a 32-byte digest as 64 lowercase hex characters into `out`.
fn sha256ToHex(digest: [32]u8, out: *[64]u8) void {
    const hex = "0123456789abcdef";
    for (digest, 0..) |b, i| {
        out[i * 2] = hex[b >> 4];
        out[i * 2 + 1] = hex[b & 0x0f];
    }
}

/// Format a 64-byte digest as 128 lowercase hex characters into `out`.
fn sha512ToHex(digest: [64]u8, out: *[128]u8) void {
    const hex = "0123456789abcdef";
    for (digest, 0..) |b, i| {
        out[i * 2] = hex[b >> 4];
        out[i * 2 + 1] = hex[b & 0x0f];
    }
}

/// Hash algorithm used by an aggregate/sidecar checksum-file entry.
const ChecksumAlgo = enum {
    sha256,
    sha512,

    fn label(self: ChecksumAlgo) []const u8 {
        return switch (self) {
            .sha256 => "sha256",
            .sha512 => "sha512",
        };
    }

    fn hexLen(self: ChecksumAlgo) usize {
        return switch (self) {
            .sha256 => 64,
            .sha512 => 128,
        };
    }
};

const ChecksumEntry = struct {
    hex: []const u8,
    name: []const u8,
    algo: ChecksumAlgo,
};

/// Parse a `SHA256 (<name>) = <hex>` / `SHA512 (<name>) = <hex>` BSD-shasum
/// line for the given `prefix`/`algo`. Returns null if `line` doesn't start
/// with `prefix` or the hex doesn't match `algo`'s expected width.
fn parseBsdChecksumLine(line: []const u8, prefix: []const u8, algo: ChecksumAlgo) ?ChecksumEntry {
    if (line.len <= prefix.len or !std.mem.startsWith(u8, line, prefix)) return null;
    const rest = line[prefix.len..];
    const close = std.mem.indexOfScalar(u8, rest, ')') orelse return null;
    const name = rest[0..close];
    const after = rest[close + 1 ..];
    if (after.len < 4 or !std.mem.startsWith(u8, after, " = ")) return null;
    const hex = after[3..];
    if (!isHexOfLen(hex, algo.hexLen())) return null;
    return .{ .hex = hex, .name = stripDotSlash(name), .algo = algo };
}

/// Parse a GNU coreutils `<hex>  <name>` / `<hex> *<name>` line for the
/// given `algo`. Returns null if `line` doesn't start with a hex digest of
/// `algo`'s expected width followed by a space/tab.
fn parseGnuChecksumLine(line: []const u8, algo: ChecksumAlgo) ?ChecksumEntry {
    const hex_len = algo.hexLen();
    if (line.len < hex_len + 1 + 1) return null;
    const hex = line[0..hex_len];
    if (!isHexOfLen(hex, hex_len)) return null;
    if (line[hex_len] != ' ' and line[hex_len] != '\t') return null;
    var name_start: usize = hex_len + 1;
    while (name_start < line.len and (line[name_start] == ' ' or line[name_start] == '\t')) {
        name_start += 1;
    }
    if (name_start < line.len and line[name_start] == '*') name_start += 1;
    if (name_start >= line.len) return null;
    return .{ .hex = hex, .name = stripDotSlash(line[name_start..]), .algo = algo };
}

/// Parse a single line from an aggregate checksum file. Supports SHA-256
/// (64-hex) and SHA-512 (128-hex) entries in either form:
///   GNU coreutils: `<hex>  <name>` or `<hex> *<name>` (binary-mode marker)
///   BSD shasum:    `SHA256 (<name>) = <hex>` / `SHA512 (<name>) = <hex>`
/// Strips a leading `./` from the filename. Returns null for blank lines,
/// `#` comment lines, or anything we can't recognize. The wider SHA-512
/// width is tried before SHA-256 so a 128-hex GNU line isn't mistaken for a
/// truncated SHA-256 one.
fn parseChecksumLine(raw: []const u8) ?ChecksumEntry {
    var line = raw;
    while (line.len > 0 and (line[line.len - 1] == '\r' or line[line.len - 1] == '\n' or
        line[line.len - 1] == ' ' or line[line.len - 1] == '\t'))
    {
        line = line[0 .. line.len - 1];
    }
    while (line.len > 0 and (line[0] == ' ' or line[0] == '\t')) line = line[1..];
    if (line.len == 0) return null;
    if (line[0] == '#') return null;

    if (parseBsdChecksumLine(line, "SHA256 (", .sha256)) |e| return e;
    if (parseBsdChecksumLine(line, "SHA512 (", .sha512)) |e| return e;

    if (parseGnuChecksumLine(line, .sha512)) |e| return e;
    if (parseGnuChecksumLine(line, .sha256)) |e| return e;

    return null;
}

fn stripDotSlash(name: []const u8) []const u8 {
    if (name.len >= 2 and name[0] == '.' and name[1] == '/') return name[2..];
    return name;
}

/// Filename equality used when matching a checksum-file entry to a target
/// asset basename. Case-insensitive (Windows + Unix asset names mix), and
/// matches by basename so `./foo` and `foo` both work after `stripDotSlash`.
fn checksumNameMatches(entry_name: []const u8, target: []const u8) bool {
    const last_slash = std.mem.lastIndexOfAny(u8, entry_name, "/\\");
    const basename = if (last_slash) |i| entry_name[i + 1 ..] else entry_name;
    return std.ascii.eqlIgnoreCase(basename, target);
}

/// Search an aggregate checksum-file body for the entry matching
/// `target_name` and return it (hex digest, name, and detected algorithm).
/// Returns null if no entry matches.
///
/// Recognised formats:
///   - GNU coreutils: `<hex>  <name>` or `<hex> *<name>` (SHA-256 or SHA-512)
///   - BSD shasum:    `SHA256 (<name>) = <hex>` / `SHA512 (<name>) = <hex>`
///   - Windows `certutil -hashfile <name> SHA256`, which BurntSushi/ripgrep
///     and friends publish as Windows `.sha256` sidecars:
///         SHA256 hash of <name>:
///         <hex>
///         CertUtil: -hashfile command completed successfully.
fn lookupChecksum(content: []const u8, target_name: []const u8) ?ChecksumEntry {
    const certutil_prefix = "SHA256 hash of ";
    var pending_certutil_name: ?[]const u8 = null;
    var it = std.mem.splitScalar(u8, content, '\n');
    while (it.next()) |raw_line| {
        // Trim trailing whitespace/CR so we can recognise certutil's CRLF
        // output without dragging the trim logic into every branch below.
        var line = raw_line;
        while (line.len > 0 and (line[line.len - 1] == '\r' or
            line[line.len - 1] == ' ' or line[line.len - 1] == '\t'))
        {
            line = line[0 .. line.len - 1];
        }

        // certutil header line: capture the asset name; the next bare 64-hex
        // line is its digest.
        if (std.mem.startsWith(u8, line, certutil_prefix) and
            std.mem.endsWith(u8, line, ":"))
        {
            pending_certutil_name = line[certutil_prefix.len .. line.len - 1];
            continue;
        }

        // certutil digest line: a bare 64-hex line immediately following a
        // header. Any other non-empty line terminates the certutil block.
        if (pending_certutil_name) |name| {
            if (line.len == 64 and isHex64(line)) {
                if (checksumNameMatches(name, target_name)) {
                    return .{ .hex = line, .name = name, .algo = .sha256 };
                }
                pending_certutil_name = null;
                continue;
            }
            if (line.len > 0) pending_certutil_name = null;
        }

        const entry = parseChecksumLine(line) orelse continue;
        if (checksumNameMatches(entry.name, target_name)) return entry;
    }
    return null;
}

/// Returns true if `name` looks like a checksum file (SHA-256 or SHA-512)
/// rather than a signature, key, or unrelated checksum (md5/sha1).
fn isChecksumFile(name: []const u8) bool {
    const reject_suffixes = [_][]const u8{
        ".sig", ".asc",    ".pem",     ".pub",  ".gpg",     ".minisig",
        ".md5", ".md5sum", ".md5sums", ".sha1", ".sha1sum",
    };
    for (reject_suffixes) |s| {
        if (std.ascii.endsWithIgnoreCase(name, s)) return false;
    }
    if (std.ascii.endsWithIgnoreCase(name, ".sha256")) return true;
    if (std.ascii.endsWithIgnoreCase(name, ".sha256sum")) return true;
    if (std.ascii.endsWithIgnoreCase(name, ".sha256sums")) return true;
    if (std.ascii.endsWithIgnoreCase(name, ".sha256sum.txt")) return true;
    if (std.ascii.endsWithIgnoreCase(name, ".sha256sums.txt")) return true;
    if (std.ascii.endsWithIgnoreCase(name, ".sha512")) return true;
    if (std.ascii.endsWithIgnoreCase(name, ".sha512sum")) return true;
    if (std.ascii.endsWithIgnoreCase(name, ".sha512sums")) return true;
    if (std.ascii.endsWithIgnoreCase(name, ".sha512sum.txt")) return true;
    if (std.ascii.endsWithIgnoreCase(name, ".sha512sums.txt")) return true;
    if (containsIgnoreCase(name, "checksum")) return true;
    if (containsIgnoreCase(name, "sha256sums")) return true;
    if (containsIgnoreCase(name, "sha512sums")) return true;
    if (containsIgnoreCase(name, "shasums256")) return true;
    if (containsIgnoreCase(name, "shasums512")) return true;
    if (std.ascii.eqlIgnoreCase(name, "SHA256SUMS")) return true;
    if (std.ascii.eqlIgnoreCase(name, "SHA512SUMS")) return true;
    return false;
}

const sha256_sidecar_suffixes = [_][]const u8{
    ".sha256sums.txt",
    ".sha256sum.txt",
    ".sha256.txt",
    ".sha256sums",
    ".sha256sum",
    ".sha256",
};

const sha512_sidecar_suffixes = [_][]const u8{
    ".sha512sums.txt",
    ".sha512sum.txt",
    ".sha512.txt",
    ".sha512sums",
    ".sha512sum",
    ".sha512",
};

const archive_stem_suffixes = [_][]const u8{
    ".tar.gz",
    ".tar.xz",
    ".tar.zst",
    ".tar.bz2",
    ".wasm.gz",
    ".wasm.xz",
    ".wasm.zst",
    ".tgz",
    ".txz",
    ".tzst",
    ".tbz2",
    ".zip",
    ".deb",
    ".rpm",
    ".apk",
    ".msi",
    ".pkg",
    ".dmg",
    ".exe",
    ".wasm",
};

fn checksumSidecarStem(name: []const u8, suffixes: []const []const u8) ?[]const u8 {
    for (suffixes) |s| {
        if (name.len > s.len and std.ascii.endsWithIgnoreCase(name, s)) {
            return name[0 .. name.len - s.len];
        }
    }
    return null;
}

fn assetArchiveStem(asset_name: []const u8) ?[]const u8 {
    for (archive_stem_suffixes) |s| {
        if (asset_name.len > s.len and std.ascii.endsWithIgnoreCase(asset_name, s)) {
            return asset_name[0 .. asset_name.len - s.len];
        }
    }
    return null;
}

fn isChecksumSidecarForAsset(checksum_name: []const u8, asset_name: []const u8) bool {
    const stem = checksumSidecarStem(checksum_name, &sha256_sidecar_suffixes) orelse
        checksumSidecarStem(checksum_name, &sha512_sidecar_suffixes) orelse
        return false;
    if (std.ascii.eqlIgnoreCase(stem, asset_name)) return true;
    if (assetArchiveStem(asset_name)) |archive_stem| {
        if (std.ascii.eqlIgnoreCase(stem, archive_stem)) return true;
    }
    return false;
}

fn isChecksumSidecarForAnyAsset(assets: []const Asset, checksum_name: []const u8) bool {
    for (assets) |other| {
        if (std.mem.eql(u8, other.name, checksum_name)) continue;
        if (isSidecarAsset(other.name)) continue;
        if (isChecksumSidecarForAsset(checksum_name, other.name)) return true;
    }
    return false;
}

/// Locate the sidecar checksum asset for `asset_name` matching any suffix in
/// `suffixes`. Prefers an exact `<asset_name><suffix>` sidecar (e.g.
/// `foo.tar.gz.sha256`), then falls back to `<archive_stem><suffix>` (e.g.
/// `foo.sha256` or `foo.sha256sum` for `foo.tar.gz`, as published by
/// `reubeno/brush` and `zellij-org/zellij`) unless `<archive_stem>` is the
/// exact name of a sibling asset in `assets`.
fn findSidecarChecksumAsset(
    assets: []const Asset,
    asset_name: []const u8,
    suffixes: []const []const u8,
) ?Asset {
    for (assets) |a| {
        if (std.mem.eql(u8, a.name, asset_name)) continue;
        const stem = checksumSidecarStem(a.name, suffixes) orelse continue;
        if (std.ascii.eqlIgnoreCase(stem, asset_name)) return a;
    }
    if (assetArchiveStem(asset_name)) |archive_stem| {
        for (assets) |a| {
            if (std.mem.eql(u8, a.name, asset_name)) continue;
            const stem = checksumSidecarStem(a.name, suffixes) orelse continue;
            if (!std.ascii.eqlIgnoreCase(stem, archive_stem)) continue;
            var matches_exact_sibling = false;
            for (assets) |other| {
                if (std.mem.eql(u8, other.name, asset_name)) continue;
                if (std.ascii.eqlIgnoreCase(other.name, stem)) {
                    matches_exact_sibling = true;
                    break;
                }
            }
            if (!matches_exact_sibling) return a;
        }
    }
    return null;
}

/// Locate the best checksum asset for `asset_name` in the release's asset
/// list. Prefers a `<asset>.sha256`/`.sha256sum` (or `<stem>.sha256[sum]`)
/// sidecar, then a `<asset>.sha512`/`.sha512sum` (or `<stem>.sha512[sum]`)
/// sidecar, then falls back to a release-wide aggregate checksum file
/// (`checksums.txt`, `SHA256SUMS`, `SHA512SUMS`, ...) while skipping per-asset
/// sidecars that belong to sibling assets. Returns null when none is available.
fn findChecksumAsset(assets: []const Asset, asset_name: []const u8) ?Asset {
    if (findSidecarChecksumAsset(assets, asset_name, &sha256_sidecar_suffixes)) |a| return a;
    if (findSidecarChecksumAsset(assets, asset_name, &sha512_sidecar_suffixes)) |a| return a;
    for (assets) |a| {
        if (std.mem.eql(u8, a.name, asset_name)) continue;
        if (isChecksumSidecarForAnyAsset(assets, a.name)) continue;
        if (isChecksumFile(a.name)) return a;
    }
    return null;
}

fn collectChecksumEntries(
    allocator: std.mem.Allocator,
    content: []const u8,
) !std.ArrayListUnmanaged(ChecksumEntry) {
    var list: std.ArrayListUnmanaged(ChecksumEntry) = .empty;
    errdefer list.deinit(allocator);

    const certutil_prefix = "SHA256 hash of ";
    var pending_certutil_name: ?[]const u8 = null;
    var it = std.mem.splitScalar(u8, content, '\n');
    while (it.next()) |raw_line| {
        var line = raw_line;
        while (line.len > 0 and (line[line.len - 1] == '\r' or
            line[line.len - 1] == ' ' or line[line.len - 1] == '\t'))
        {
            line = line[0 .. line.len - 1];
        }

        if (std.mem.startsWith(u8, line, certutil_prefix) and
            std.mem.endsWith(u8, line, ":"))
        {
            pending_certutil_name = line[certutil_prefix.len .. line.len - 1];
            continue;
        }

        if (pending_certutil_name) |name| {
            if (line.len == 64 and isHex64(line)) {
                try list.append(allocator, .{ .hex = line, .name = name, .algo = .sha256 });
                pending_certutil_name = null;
                continue;
            }
            if (line.len > 0) pending_certutil_name = null;
        }

        const entry = parseChecksumLine(line) orelse continue;
        try list.append(allocator, entry);
    }
    return list;
}

fn collectExtractedFilesRecursive(
    allocator: std.mem.Allocator,
    io: Io,
    dir: Dir,
    prefix: []const u8,
    out: *std.ArrayListUnmanaged([]const u8),
) !void {
    var iter = dir.iterate();
    while (try iter.next(io)) |entry| {
        if (std.mem.eql(u8, entry.name, "__MACOSX") or std.mem.startsWith(u8, entry.name, "._")) continue;
        const rel = if (prefix.len > 0)
            try allocator.print("{s}{c}{s}", .{ prefix, std.fs.path.sep, entry.name })
        else
            try allocator.dupe(u8, entry.name);
        errdefer allocator.free(rel);

        switch (entry.kind) {
            .file => try out.append(allocator, rel),
            .directory => {
                defer allocator.free(rel);
                var sub = try dir.openDir(io, entry.name, .{ .iterate = true });
                defer sub.close(io);
                try collectExtractedFilesRecursive(allocator, io, sub, rel, out);
            },
            else => allocator.free(rel),
        }
    }
}

fn pathEqualsNormalizedIgnoreCase(a_raw: []const u8, b_raw: []const u8) bool {
    const a = stripDotSlash(a_raw);
    const b = stripDotSlash(b_raw);
    if (a.len != b.len) return false;
    for (a, b) |ca, cb| {
        const na = if (ca == '\\') '/' else std.ascii.toLower(ca);
        const nb = if (cb == '\\') '/' else std.ascii.toLower(cb);
        if (na != nb) return false;
    }
    return true;
}

fn matchExtractedFileForEntry(
    extracted_files: []const []const u8,
    entry_name: []const u8,
) ?[]const u8 {
    for (extracted_files) |rel| {
        if (pathEqualsNormalizedIgnoreCase(rel, entry_name)) return rel;
    }
    var matched: ?[]const u8 = null;
    for (extracted_files) |rel| {
        const rel_base = std.fs.path.basename(rel);
        if (checksumNameMatches(entry_name, rel_base)) {
            if (matched != null) return null;
            matched = rel;
        }
    }
    return matched;
}

/// Verify a per-asset checksum sidecar whose entries name files inside the
/// archive rather than the outer archive filename (e.g. `zellij-org/zellij`
/// publishes `zellij-<target>.sha256sum` containing
/// `<sha256>  target/<target>/release/zellij` for `zellij-<target>.tar.gz`).
fn verifyArchiveMemberChecksums(
    allocator: std.mem.Allocator,
    io: Io,
    cache_dir: []const u8,
    checksum_asset_name: []const u8,
    asset_name: []const u8,
    download_path: []const u8,
    checksum_bytes: []const u8,
    w: *Writer,
    err_w: *Writer,
) !?VerifyOutcome {
    if (!isChecksumSidecarForAsset(checksum_asset_name, asset_name)) return null;
    if (archive.detectFormat(asset_name) == .unknown) return null;

    var entries = try collectChecksumEntries(allocator, checksum_bytes);
    defer entries.deinit(allocator);
    if (entries.items.len == 0) return null;

    const extract_dir_name = try allocator.print(".verify-extract-{s}", .{asset_name});
    defer allocator.free(extract_dir_name);
    const extract_dir_path = try allocator.print("{s}{c}{s}", .{
        cache_dir, std.fs.path.sep, extract_dir_name,
    });
    defer allocator.free(extract_dir_path);

    var cache_dir_handle = try Dir.openDirAbsolute(io, cache_dir, .{});
    defer cache_dir_handle.close(io);
    cache_dir_handle.deleteTree(io, extract_dir_name) catch {};
    defer cache_dir_handle.deleteTree(io, extract_dir_name) catch {};

    try cache_dir_handle.createDir(io, extract_dir_name, .default_dir);
    var extract_dir = try cache_dir_handle.openDir(io, extract_dir_name, .{ .iterate = true });
    defer extract_dir.close(io);

    archive.extractAuto(allocator, io, extract_dir, download_path, 0) catch return null;

    var extracted_files: std.ArrayListUnmanaged([]const u8) = .empty;
    defer {
        for (extracted_files.items) |rel| allocator.free(rel);
        extracted_files.deinit(allocator);
    }
    try collectExtractedFilesRecursive(allocator, io, extract_dir, "", &extracted_files);
    if (extracted_files.items.len == 0) return null;

    for (entries.items) |entry| {
        if (matchExtractedFileForEntry(extracted_files.items, entry.name) == null) {
            return null;
        }
    }

    var first_algo: ChecksumAlgo = entries.items[0].algo;
    var first_hex_buf: [12]u8 = undefined;
    for (entries.items, 0..) |entry, idx| {
        const rel = matchExtractedFileForEntry(extracted_files.items, entry.name).?;
        const member_path = try allocator.print("{s}{c}{s}", .{
            extract_dir_path, std.fs.path.sep, rel,
        });
        defer allocator.free(member_path);

        var actual_hex_buf: [128]u8 = undefined;
        const actual_hex: []const u8 = switch (entry.algo) {
            .sha256 => blk: {
                const digest = computeFileSha256(io, member_path) catch |err| {
                    try err_w.print("error: failed to hash '{s}': {}\n", .{ member_path, err });
                    try err_w.flush();
                    return err;
                };
                sha256ToHex(digest, actual_hex_buf[0..64]);
                break :blk actual_hex_buf[0..64];
            },
            .sha512 => blk: {
                const digest = computeFileSha512(io, member_path) catch |err| {
                    try err_w.print("error: failed to hash '{s}': {}\n", .{ member_path, err });
                    try err_w.flush();
                    return err;
                };
                sha512ToHex(digest, actual_hex_buf[0..128]);
                break :blk actual_hex_buf[0..128];
            },
        };

        if (!hexEqIgnoreCase(entry.hex, actual_hex)) {
            try err_w.print(
                "error: {s} mismatch for {s}\n  expected: {s}\n  actual:   {s}\n  source:   {s}\n",
                .{ entry.algo.label(), asset_name, entry.hex, actual_hex, checksum_asset_name },
            );
            try err_w.flush();
            return error.ChecksumMismatch;
        }

        if (idx == 0) {
            first_algo = entry.algo;
            @memcpy(&first_hex_buf, actual_hex[0..12]);
        }
    }

    try w.print("verified {s} {s}... ({s})\n", .{
        first_algo.label(),
        first_hex_buf[0..],
        checksum_asset_name,
    });
    try w.flush();
    return .sha256_verified;
}

/// Stream the file at `path` through SHA-256 and return the 32-byte digest.
pub fn computeFileSha256(io: Io, path: []const u8) ![32]u8 {
    var file = try Dir.openFileAbsolute(io, path, .{});
    defer file.close(io);
    var read_buf: [64 * 1024]u8 = undefined;
    var file_reader = file.reader(io, &read_buf);
    var hasher = Sha256.init(.{});
    var chunk: [64 * 1024]u8 = undefined;
    while (true) {
        const n = try file_reader.interface.readSliceShort(&chunk);
        if (n == 0) break;
        hasher.update(chunk[0..n]);
        if (n < chunk.len) break;
    }
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    return digest;
}

/// Stream the file at `path` through SHA-512 and return the 64-byte digest.
fn computeFileSha512(io: Io, path: []const u8) ![64]u8 {
    var file = try Dir.openFileAbsolute(io, path, .{});
    defer file.close(io);
    var read_buf: [64 * 1024]u8 = undefined;
    var file_reader = file.reader(io, &read_buf);
    var hasher = Sha512.init(.{});
    var chunk: [64 * 1024]u8 = undefined;
    while (true) {
        const n = try file_reader.interface.readSliceShort(&chunk);
        if (n == 0) break;
        hasher.update(chunk[0..n]);
        if (n < chunk.len) break;
    }
    var digest: [64]u8 = undefined;
    hasher.final(&digest);
    return digest;
}

/// Run Phase 1 verification on `download_path` against a published sidecar
/// or aggregate checksum file, whether it uses SHA-256 or SHA-512. On
/// `mismatch` this function prints the diagnostic and returns
/// `error.ChecksumMismatch`; the caller is responsible for deleting the
/// cached file and exiting.
pub fn verifyDownloadedAssetSha256(
    allocator: std.mem.Allocator,
    io: Io,
    cache_dir: []const u8,
    assets: []const Asset,
    asset_name: []const u8,
    download_path: []const u8,
    debug_w: ?*Writer,
    auth_header: ?[]const u8,
    w: *Writer,
    err_w: *Writer,
) !VerifyOutcome {
    const checksum_asset = findChecksumAsset(assets, asset_name) orelse {
        return .no_verification;
    };

    debugLog(debug_w, "debug: checksum asset: {s}\n", .{checksum_asset.name});

    const checksum_path = try allocator.print("{s}{c}{s}", .{
        cache_dir, std.fs.path.sep, checksum_asset.name,
    });
    defer allocator.free(checksum_path);
    defer Dir.deleteFileAbsolute(io, checksum_path) catch {};

    const checksum_dl = assetDownload(checksum_asset, auth_header != null);
    http.downloadToFile(allocator, io, checksum_dl.url, checksum_path, .{
        .auth_header = auth_header,
        .accept = checksum_dl.accept,
        .debug_w = debug_w,
    }) catch |err| {
        try err_w.print("error: failed to download checksum file '{s}': {}\n", .{ checksum_asset.name, err });
        try err_w.flush();
        return error.ChecksumDownloadFailed;
    };

    const checksum_bytes = blk: {
        var dir = try Dir.openDirAbsolute(io, cache_dir, .{});
        defer dir.close(io);
        break :blk try dir.readFileAlloc(io, checksum_asset.name, allocator, Io.Limit.limited(16 * 1024 * 1024));
    };
    defer allocator.free(checksum_bytes);

    const expected = lookupChecksum(checksum_bytes, asset_name) orelse {
        if (try verifyArchiveMemberChecksums(
            allocator,
            io,
            cache_dir,
            checksum_asset.name,
            asset_name,
            download_path,
            checksum_bytes,
            w,
            err_w,
        )) |outcome| {
            return outcome;
        }
        try err_w.print("error: checksum file '{s}' has no entry for '{s}'\n", .{ checksum_asset.name, asset_name });
        try err_w.flush();
        return error.ChecksumEntryMissing;
    };

    var actual_hex_buf: [128]u8 = undefined;
    const actual_hex: []const u8 = switch (expected.algo) {
        .sha256 => blk: {
            const digest = computeFileSha256(io, download_path) catch |err| {
                try err_w.print("error: failed to hash '{s}': {}\n", .{ download_path, err });
                try err_w.flush();
                return err;
            };
            sha256ToHex(digest, actual_hex_buf[0..64]);
            break :blk actual_hex_buf[0..64];
        },
        .sha512 => blk: {
            const digest = computeFileSha512(io, download_path) catch |err| {
                try err_w.print("error: failed to hash '{s}': {}\n", .{ download_path, err });
                try err_w.flush();
                return err;
            };
            sha512ToHex(digest, actual_hex_buf[0..128]);
            break :blk actual_hex_buf[0..128];
        },
    };

    if (!hexEqIgnoreCase(expected.hex, actual_hex)) {
        try err_w.print(
            "error: {s} mismatch for {s}\n  expected: {s}\n  actual:   {s}\n  source:   {s}\n",
            .{ expected.algo.label(), asset_name, expected.hex, actual_hex, checksum_asset.name },
        );
        try err_w.flush();
        return error.ChecksumMismatch;
    }

    try w.print("verified {s} {s}... ({s})\n", .{ expected.algo.label(), actual_hex[0..12], checksum_asset.name });
    try w.flush();
    return .sha256_verified;
}

/// Extract the 64-hex SHA-256 from an asset's GitHub `digest` field
/// (`"sha256:<hex>"`). Returns null when the matching asset has no digest
/// (uploaded before 2025-06-03), the algorithm isn't sha256, or the hex is
/// malformed.
fn lookupAssetDigest(assets: []const Asset, asset_name: []const u8) ?[]const u8 {
    const prefix = "sha256:";
    for (assets) |a| {
        if (!std.mem.eql(u8, a.name, asset_name)) continue;
        const d = a.digest orelse return null;
        if (d.len <= prefix.len) return null;
        if (!std.ascii.eqlIgnoreCase(d[0..prefix.len], prefix)) return null;
        const hex = d[prefix.len..];
        if (!isHex64(hex)) return null;
        return hex;
    }
    return null;
}

/// Verify `download_path` against the SHA-256 `digest` GitHub publishes
/// inline on the release asset (added 2025-06-03). Costs no extra network
/// request — the digest already arrived in the release JSON. The trust root
/// is GitHub itself (identical to a CI-generated `.sha256` sidecar): it
/// attests integrity, not independent provenance. Returns `.no_verification`
/// when the asset carries no usable digest. On mismatch, prints a diagnostic
/// and returns `error.ChecksumMismatch`; the caller deletes the cached file.
pub fn verifyDownloadedAssetGithubDigest(
    io: Io,
    assets: []const Asset,
    asset_name: []const u8,
    download_path: []const u8,
    debug_w: ?*Writer,
    w: *Writer,
    err_w: *Writer,
) !VerifyOutcome {
    const expected_hex = lookupAssetDigest(assets, asset_name) orelse {
        return .no_verification;
    };

    debugLog(debug_w, "debug: github asset digest: sha256:{s}\n", .{expected_hex});

    const digest = computeFileSha256(io, download_path) catch |err| {
        try err_w.print("error: failed to hash '{s}': {}\n", .{ download_path, err });
        try err_w.flush();
        return err;
    };
    var actual_hex: [64]u8 = undefined;
    sha256ToHex(digest, &actual_hex);

    if (!hexEqIgnoreCase(expected_hex, &actual_hex)) {
        try err_w.print(
            "error: SHA256 mismatch for {s}\n  expected: {s}\n  actual:   {s}\n  source:   GitHub release asset digest\n",
            .{ asset_name, expected_hex, &actual_hex },
        );
        try err_w.flush();
        return error.ChecksumMismatch;
    }

    try w.print("verified github sha256 {s}... (release asset digest)\n", .{actual_hex[0..12]});
    try w.flush();
    return .github_digest_verified;
}
/// the X.509 chain to the embedded Fulcio root, the artifact ECDSA
/// signature, and the Rekor SET. Returns `.no_verification` when no bundle
/// asset is published. On any verification failure, prints a diagnostic and
/// returns an error; the caller deletes the cached file and exits.
pub fn verifyDownloadedAssetSigstore(
    allocator: std.mem.Allocator,
    io: Io,
    cache_dir: []const u8,
    assets: []const Asset,
    asset_name: []const u8,
    download_path: []const u8,
    debug_w: ?*Writer,
    auth_header: ?[]const u8,
    w: *Writer,
    err_w: *Writer,
) !VerifyOutcome {
    const views = try allocator.alloc(sigstore.AssetView, assets.len);
    defer allocator.free(views);
    const have_auth = auth_header != null;
    for (assets, 0..) |a, i| {
        views[i] = .{ .name = a.name, .browser_download_url = assetDownload(a, have_auth).url };
    }

    const bundle_asset = sigstore.findBundleAsset(views, asset_name) orelse {
        return .no_verification;
    };

    debugLog(debug_w, "debug: sigstore bundle asset: {s}\n", .{bundle_asset.name});

    const bundle_path = try allocator.print("{s}{c}{s}", .{
        cache_dir, std.fs.path.sep, bundle_asset.name,
    });
    defer allocator.free(bundle_path);
    defer Dir.deleteFileAbsolute(io, bundle_path) catch {};

    http.downloadToFile(allocator, io, bundle_asset.browser_download_url, bundle_path, .{
        .auth_header = auth_header,
        .accept = if (have_auth) asset_octet_accept else null,
        .debug_w = debug_w,
    }) catch |err| {
        try err_w.print("error: failed to download sigstore bundle '{s}': {}\n", .{ bundle_asset.name, err });
        try err_w.flush();
        return error.SigstoreDownloadFailed;
    };

    const bundle_bytes = blk: {
        var dir = try Dir.openDirAbsolute(io, cache_dir, .{});
        defer dir.close(io);
        break :blk try dir.readFileAlloc(io, bundle_asset.name, allocator, Io.Limit.limited(8 * 1024 * 1024));
    };
    defer allocator.free(bundle_bytes);

    var bundle = sigstore.parseBundle(allocator, bundle_bytes) catch |err| {
        try err_w.print("error: failed to parse sigstore bundle '{s}': {s}\n", .{ bundle_asset.name, @errorName(err) });
        try err_w.flush();
        return error.SigstoreParseFailed;
    };
    defer bundle.deinit();

    const rekor = sigstore.embeddedRekorKey(allocator) catch |err| {
        try err_w.print("error: failed to load embedded Rekor key: {s}\n", .{@errorName(err)});
        try err_w.flush();
        return err;
    };

    var file = try Dir.openFileAbsolute(io, download_path, .{});
    defer file.close(io);

    const identity = sigstore.verifyBundle(allocator, io, bundle, rekor, file, asset_name) catch |err| {
        try err_w.print("error: sigstore verification failed for '{s}': {s}\n", .{ asset_name, @errorName(err) });
        try err_w.flush();
        return error.SigstoreVerificationFailed;
    };

    var digest_hex: [64]u8 = undefined;
    sha256ToHex(identity.artifact_digest, &digest_hex);
    var observation_time_buf: [20]u8 = undefined;
    const observation_time_iso = authenticode.formatUnixTimeIso(
        identity.integrated_time,
        &observation_time_buf,
    );
    switch (identity.observation) {
        .rekor => {
            const observation = bundle.rekor orelse
                return error.SigstoreVerificationFailed;
            try w.print(
                "verified sigstore: sha256 {s}... (rekor t={s}, log {d})\n",
                .{
                    digest_hex[0..12],
                    observation_time_iso,
                    observation.log_index,
                },
            );
        },
        .rfc3161 => try w.print(
            "verified sigstore: sha256 {s}... (rfc3161 t={s})\n",
            .{ digest_hex[0..12], observation_time_iso },
        ),
    }
    if (identity.identity.primarySubject()) |subject| {
        try w.print("  identity: {s}\n", .{subject});
    }
    if (identity.identity.oidc_issuer) |issuer| {
        try w.print("  issuer:   {s}\n", .{issuer});
    }
    if (identity.inclusion_verified) {
        const cp_note: []const u8 = if (identity.checkpoint_verified) " + checkpoint" else "";
        if (bundle.rekor) |observation| {
            if (observation.inclusion) |inc| {
                try w.print("  inclusion: tree size {d}{s}\n", .{
                    inc.tree_size,
                    cp_note,
                });
            }
        }
    }
    try w.flush();
    return .sigstore_verified;
}

/// Verify a GitHub-native artifact attestation for `download_path`.
///
/// Unlike the sidecar verifier above, nothing about this stage is
/// published as a release asset. GitHub records the attestation against
/// the artifact's SHA-256 at build time, and we look it up by hashing
/// what we actually downloaded. That makes it independent of the release
/// author: a tampered asset simply has no attestation for its digest.
///
/// Fail-closed rules, in order of subtlety:
///
///   * A *successful* API response listing no attestations returns
///     `.no_verification`, preserving every existing fallback. Most
///     releases have no attestations and must keep working.
///   * Any API, auth, rate-limit, or bundle transport failure is an
///     error. We cannot distinguish "no attestation exists" from "we
///     were prevented from seeing it", so we refuse to treat the latter
///     as the former.
///   * If candidates exist but none verify, that is an error even though
///     a sidecar or checksum may have passed. An attestation that fails
///     to verify is evidence of a problem, not an absence of evidence.
///
/// Multiple candidates are expected: the same digest can be attested by
/// several workflow runs. Any one of them verifying under policy is
/// enough.
pub fn verifyDownloadedAssetAttestation(
    allocator: std.mem.Allocator,
    io: Io,
    repository: ?attestation.Repository,
    download_path: []const u8,
    debug_w: ?*Writer,
    auth_header: ?[]const u8,
    w: *Writer,
    err_w: *Writer,
) !VerifyOutcome {
    return verifyDownloadedAssetAttestationForHost(
        allocator,
        io,
        repository,
        download_path,
        debug_w,
        auth_header,
        auth.default_github_host,
        w,
        err_w,
    );
}

pub fn verifyDownloadedAssetAttestationForHost(
    allocator: std.mem.Allocator,
    io: Io,
    repository: ?attestation.Repository,
    download_path: []const u8,
    debug_w: ?*Writer,
    auth_header: ?[]const u8,
    github_host: []const u8,
    w: *Writer,
    err_w: *Writer,
) !VerifyOutcome {
    // Attestations are keyed by owner/repo. A bare-URL download with no
    // release context has nothing to query against.
    const repo = repository orelse {
        debugLog(debug_w, "debug: attestation: no repository context; skipping lookup\n", .{});
        return .no_verification;
    };

    const digest = try computeFileSha256(io, download_path);
    var digest_hex: [64]u8 = undefined;
    sha256ToHex(digest, &digest_hex);

    debugLog(debug_w, "debug: attestation lookup: {s}/{s} sha256:{s}\n", .{
        repo.owner, repo.repo, digest_hex[0..],
    });

    var client: std.http.Client = .{ .allocator = allocator, .io = io };
    defer client.deinit();
    try http.configureClientCaBundle(&client);

    const result = attestation.lookupForHost(
        &client,
        allocator,
        repo,
        &digest_hex,
        auth_header,
        github_host,
    ) catch |err| {
        try err_w.print(
            "error: GitHub attestation lookup failed for '{s}/{s}': {s}\n",
            .{ repo.owner, repo.repo, @errorName(err) },
        );
        try err_w.print(
            "note: pass --skip-attestation to bypass GitHub-native attestation verification\n",
            .{},
        );
        try err_w.print(
            "note: private repositories require a token with the 'attestations:read' permission\n",
            .{},
        );
        try err_w.flush();
        return error.AttestationLookupFailed;
    };
    defer result.deinit();

    const bundles = switch (result) {
        .none => {
            debugLog(debug_w, "debug: attestation: none published for this digest\n", .{});
            return .no_verification;
        },
        .found => |set| set.items,
    };

    debugLog(debug_w, "debug: attestation: {d} candidate(s)\n", .{bundles.len});

    const repository_uri = try allocator.print(
        "https://{s}/{s}/{s}",
        .{ github_host, repo.owner, repo.repo },
    );
    defer allocator.free(repository_uri);
    const owner_uri = try allocator.print(
        "https://{s}/{s}",
        .{ github_host, repo.owner },
    );
    defer allocator.free(owner_uri);

    const policy: sigstore.VerificationPolicy = .{
        // The API request carries `?predicate_type=provenance`, but that is
        // an unsigned server-side filter that also admits older provenance
        // versions. Pin the signed `predicateType` locally instead, to the
        // same value `gh attestation verify` enforces by default.
        .expected_predicate_type = "https://slsa.dev/provenance/v1",
        .expected_repository_uri = repository_uri,
        .expected_owner_uri = owner_uri,
        // The attestation names the artifact by digest, and the local
        // filename is chosen by the downloader, so name matching would be
        // meaningless here.
        .subject_binding = .digest_only,
    };

    const rekor = sigstore.embeddedRekorKey(allocator) catch |err| {
        try err_w.print("error: failed to load embedded Rekor key: {s}\n", .{@errorName(err)});
        try err_w.flush();
        return err;
    };

    var last_err: ?anyerror = null;
    for (bundles, 0..) |candidate, i| {
        // GitHub files attestations under the repository's numeric id, so
        // this is still correct after a rename or transfer even though the
        // certificate's repository URI is not.
        var id_buf: [20]u8 = undefined;
        const candidate_policy: sigstore.VerificationPolicy = blk: {
            var p = policy;
            if (candidate.repository_id) |id| {
                p.expected_repository_id = std.fmt.bufPrint(&id_buf, "{d}", .{id}) catch null;
            }
            break :blk p;
        };

        var bundle = sigstore.parseBundle(allocator, candidate.json) catch |err| {
            debugLog(debug_w, "debug: attestation candidate {d}: parse failed: {s}\n", .{ i, @errorName(err) });
            last_err = err;
            continue;
        };
        defer bundle.deinit();

        var file = try Dir.openFileAbsolute(io, download_path, .{});
        defer file.close(io);

        const identity = sigstore.verifyBundleWithPolicy(
            allocator,
            io,
            bundle,
            rekor,
            file,
            "",
            candidate_policy,
        ) catch |err| {
            debugLog(debug_w, "debug: attestation candidate {d}: {s}\n", .{ i, @errorName(err) });
            last_err = err;
            continue;
        };

        try printAttestationIdentity(w, identity, digest_hex[0..12], bundle);
        return .github_attestation_verified;
    }

    try err_w.print(
        "error: {d} GitHub attestation(s) published for '{s}/{s}' sha256 {s}..., none verified: {s}\n",
        .{
            bundles.len,
            repo.owner,
            repo.repo,
            digest_hex[0..12],
            if (last_err) |e| @errorName(e) else "unknown",
        },
    );
    try err_w.print(
        "note: pass --skip-attestation to bypass GitHub-native attestation verification\n",
        .{},
    );
    try err_w.flush();
    return error.AttestationVerificationFailed;
}

/// Print the human-readable summary for a verified native attestation.
fn printAttestationIdentity(
    w: *Writer,
    identity: sigstore.VerifiedIdentity,
    digest_prefix: []const u8,
    bundle: sigstore.Bundle,
) !void {
    var time_buf: [20]u8 = undefined;
    const time_iso = authenticode.formatUnixTimeIso(identity.integrated_time, &time_buf);

    switch (identity.observation) {
        .rekor => {
            if (bundle.rekor) |observation| {
                try w.print(
                    "verified github attestation: sha256 {s}... (rekor t={s}, log {d})\n",
                    .{ digest_prefix, time_iso, observation.log_index },
                );
            } else {
                try w.print(
                    "verified github attestation: sha256 {s}... (rekor t={s})\n",
                    .{ digest_prefix, time_iso },
                );
            }
        },
        .rfc3161 => try w.print(
            "verified github attestation: sha256 {s}... (rfc3161 t={s})\n",
            .{ digest_prefix, time_iso },
        ),
    }

    if (identity.identity.source_repository_uri) |uri| {
        try w.print("  source:   {s}\n", .{uri});
    } else if (identity.identity.legacy_repository) |repo| {
        try w.print("  source:   {s}\n", .{repo});
    }
    if (identity.identity.build_config_uri) |uri| {
        try w.print("  workflow: {s}\n", .{uri});
    }
    // Only worth showing when the signing workflow differs from the
    // workflow the repository ran — i.e. a reusable workflow signed it.
    if (identity.identity.build_signer_uri) |signer| {
        const same = if (identity.identity.build_config_uri) |cfg|
            std.mem.eql(u8, cfg, signer)
        else
            false;
        if (!same) try w.print("  signer:   {s}\n", .{signer});
    }
    if (identity.identity.oidc_issuer) |issuer| {
        try w.print("  issuer:   {s}\n", .{issuer});
    }
    if (identity.inclusion_verified) {
        const cp_note: []const u8 = if (identity.checkpoint_verified) " + checkpoint" else "";
        if (bundle.rekor) |observation| {
            if (observation.inclusion) |inc| {
                try w.print("  inclusion: tree size {d}{s}\n", .{ inc.tree_size, cp_note });
            }
        }
    }
    try w.flush();
}

/// Run Authenticode verification on `download_path`. Auto-detects the
/// file shape:
///
///   * MZ-prefixed → treat as a single PE, verify its embedded
///     PKCS#7 SignedData.
///   * `PK\x03\x04`-prefixed → walk the zip in memory, find any
///     `.exe` / `.dll` / `.sys` entries, and verify each PE that
///     carries an Authenticode signature.
///   * Anything else → return `.no_verification`.
///
/// Fail-closed when a PE carries an Authenticode signature but it
/// doesn't verify. Fail-open (return `.no_verification`) when no PE
/// in the file carries any Authenticode signature — same model as
/// the sigstore / sha256 verifiers.
pub fn verifyDownloadedAssetAuthenticode(
    allocator: std.mem.Allocator,
    io: Io,
    download_path: []const u8,
    debug_w: ?*Writer,
    w: *Writer,
    err_w: *Writer,
) !VerifyOutcome {
    var file = try Dir.openFileAbsolute(io, download_path, .{});
    defer file.close(io);

    // Peek at the first 4 bytes to short-circuit on non-PE/non-zip
    // downloads before slurping the whole file into memory.
    var magic: [4]u8 = undefined;
    {
        var peek_buf: [4]u8 = undefined;
        var fr = file.reader(io, &peek_buf);
        const n = fr.interface.readSliceShort(&magic) catch 0;
        if (n < 4) return .no_verification;
    }
    const is_pe = magic[0] == 'M' and magic[1] == 'Z';
    const is_zip = std.mem.eql(u8, &magic, &[_]u8{ 'P', 'K', 0x03, 0x04 });
    if (!is_pe and !is_zip) return .no_verification;

    const stat = try file.stat(io);
    if (stat.size > authenticode.max_entry_size) {
        debugLog(debug_w, "debug: authenticode: skipping (file > {d} bytes)\n", .{authenticode.max_entry_size});
        return .no_verification;
    }

    // Read the whole file with a fresh reader (the peek above consumed
    // some bytes from the first one).
    var file2 = try Dir.openFileAbsolute(io, download_path, .{});
    defer file2.close(io);
    var read_buf: [64 * 1024]u8 = undefined;
    var fr2 = file2.reader(io, &read_buf);
    const bytes = try allocator.alloc(u8, @intCast(stat.size));
    defer allocator.free(bytes);
    try fr2.interface.readSliceAll(bytes);

    var trust = try authenticode.buildTrustBundle(allocator);
    defer trust.deinit(allocator);

    const now = Io.Clock.now(.real, io).toSeconds();

    if (is_pe) {
        return verifySinglePe(allocator, bytes, trust, now, "asset", debug_w, w, err_w);
    }
    return verifyZipPes(allocator, bytes, trust, now, debug_w, w, err_w);
}

fn verifySinglePe(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    trust: std.crypto.Certificate.Bundle,
    now: i64,
    display_name: []const u8,
    debug_w: ?*Writer,
    w: *Writer,
    err_w: *Writer,
) !VerifyOutcome {
    _ = debug_w;
    const image = authenticode.parsePe(bytes) catch return .no_verification;
    const cert_entry = (authenticode.findFirstPkcs7Entry(image) catch null) orelse
        return .no_verification;
    _ = cert_entry;

    const outcome = authenticode.verifyPe(allocator, bytes, trust, trust, now) catch |err| {
        try err_w.print("error: authenticode verification failed for '{s}': {s}\n", .{ display_name, @errorName(err) });
        try err_w.flush();
        return error.AuthenticodeVerificationFailed;
    };

    var digest_hex: [64]u8 = undefined;
    sha256ToHex(outcome.digest, &digest_hex);
    var gen_time_buf: [20]u8 = undefined;
    const gen_time_iso = authenticode.formatUnixTimeIso(outcome.gen_time, &gen_time_buf);
    try w.print("verified authenticode: sha256 {s}... (genTime {s})\n", .{ digest_hex[0..12], gen_time_iso });
    if (outcome.subject_cn.len > 0) {
        try w.print("  subject: {s}\n", .{outcome.subject_cn});
    }
    if (outcome.organization.len > 0) {
        try w.print("  org:     {s}\n", .{outcome.organization});
    }
    try w.flush();
    return .authenticode_verified;
}

fn verifyZipPes(
    allocator: std.mem.Allocator,
    zip_bytes: []const u8,
    trust: std.crypto.Certificate.Bundle,
    now: i64,
    debug_w: ?*Writer,
    w: *Writer,
    err_w: *Writer,
) !VerifyOutcome {
    var results: std.array_list.Managed(authenticode.PeEntryResult) = .init(allocator);
    defer {
        for (results.items) |r| allocator.free(r.bytes);
        results.deinit();
    }
    authenticode.walkZipPes(allocator, zip_bytes, &results) catch |err| {
        debugLog(debug_w, "debug: authenticode zip walk failed: {s}\n", .{@errorName(err)});
        return .no_verification;
    };

    var any_signed = false;
    var verified_count: usize = 0;
    var min_gen_time: i64 = std.math.maxInt(i64);
    var max_gen_time: i64 = std.math.minInt(i64);
    var first_outcome: ?authenticode.Outcome = null;
    for (results.items) |entry| {
        const image = authenticode.parsePe(entry.bytes) catch continue;
        const cert_entry = (authenticode.findFirstPkcs7Entry(image) catch null) orelse continue;
        _ = cert_entry;
        any_signed = true;
        const outcome = authenticode.verifyPe(allocator, entry.bytes, trust, trust, now) catch |err| {
            try err_w.print("error: authenticode verification failed for '{s}': {s}\n", .{ entry.name, @errorName(err) });
            try err_w.flush();
            return error.AuthenticodeVerificationFailed;
        };
        verified_count += 1;
        if (outcome.gen_time < min_gen_time) min_gen_time = outcome.gen_time;
        if (outcome.gen_time > max_gen_time) max_gen_time = outcome.gen_time;
        if (first_outcome == null) first_outcome = outcome;
    }
    if (!any_signed) return .no_verification;
    if (verified_count == 0) return .no_verification;

    if (first_outcome) |s| {
        var min_buf: [20]u8 = undefined;
        var max_buf: [20]u8 = undefined;
        const min_iso = authenticode.formatUnixTimeIso(min_gen_time, &min_buf);
        const max_iso = authenticode.formatUnixTimeIso(max_gen_time, &max_buf);
        if (min_gen_time == max_gen_time) {
            try w.print("verified authenticode: {d} PEs (genTime {s})\n", .{ verified_count, min_iso });
        } else {
            try w.print("verified authenticode: {d} PEs (genTime {s}..{s})\n", .{ verified_count, min_iso, max_iso });
        }
        if (s.subject_cn.len > 0) {
            try w.print("  subject: {s}\n", .{s.subject_cn});
        }
        if (s.organization.len > 0) {
            try w.print("  org:     {s}\n", .{s.organization});
        }
        try w.flush();
    }
    return .authenticode_verified;
}

// ---------------------------------------------------------------------------
// Asset matching by name and unified verification wrapper.
// ---------------------------------------------------------------------------

/// Run minisign verification on `download_path` using a caller-supplied
/// public key. Pure plumbing — the protocol lives in `src/minisign.zig`.
///
///   - `pubkey_b64 == null` AND no `<asset>.minisig` sidecar is published
///     → return `.no_verification` silently.
///   - `pubkey_b64 == null` AND a `<asset>.minisig` sidecar IS published
///     → print a note that minisign was not verified and return
///     `.no_verification`. A signature cannot be verified without a
///     caller-supplied trust anchor.
///   - `pubkey_b64 != null` but no `<asset>.minisig` sidecar is published
///     → fail-closed with `error.MinisignSidecarMissing`. The user
///     explicitly required minisign verification.
///   - Otherwise: download the sidecar to `cache_dir`, parse the user's
///     pubkey, parse the sidecar, check key-id, verify the artifact
///     signature (streams the file for the `ED` Blake2b-prehash variant),
///     verify the trusted-comment global signature, and print a one-line
///     summary on success.
pub fn verifyDownloadedAssetMinisign(
    allocator: std.mem.Allocator,
    io: Io,
    cache_dir: []const u8,
    assets: []const Asset,
    asset_name: []const u8,
    download_path: []const u8,
    debug_w: ?*Writer,
    auth_header: ?[]const u8,
    pubkey_b64: ?[]const u8,
    w: *Writer,
    err_w: *Writer,
) !VerifyOutcome {
    const views = try allocator.alloc(minisign.AssetView, assets.len);
    defer allocator.free(views);
    const have_auth = auth_header != null;
    for (assets, 0..) |a, i| {
        views[i] = .{ .name = a.name, .browser_download_url = assetDownload(a, have_auth).url };
    }

    const sidecar_opt = minisign.findMinisigAsset(views, asset_name);

    const key_b64 = pubkey_b64 orelse {
        if (sidecar_opt) |sidecar| {
            try w.print(
                "note: minisign signature '{s}' was not verified (no minisign key supplied)\n",
                .{sidecar.name},
            );
            try w.flush();
        }
        return .no_verification;
    };

    // Parse the pubkey first — if it's malformed there's no point in
    // touching the network.
    const pk = minisign.parsePublicKey(key_b64) catch |err| {
        try err_w.print("error: --minisign value is not a valid minisign public key ({s})\n", .{@errorName(err)});
        try err_w.flush();
        return error.MinisignPubKeyParseError;
    };

    const sidecar = sidecar_opt orelse {
        try err_w.print(
            "error: --minisign was supplied but no '{s}.minisig' sidecar is published in this release\n",
            .{asset_name},
        );
        try err_w.flush();
        return error.MinisignSidecarMissing;
    };

    debugLog(debug_w, "debug: minisign sidecar: {s}\n", .{sidecar.name});

    const sidecar_path = try allocator.print("{s}{c}{s}", .{
        cache_dir, std.fs.path.sep, sidecar.name,
    });
    defer allocator.free(sidecar_path);
    defer Dir.deleteFileAbsolute(io, sidecar_path) catch {};

    http.downloadToFile(allocator, io, sidecar.browser_download_url, sidecar_path, .{
        .auth_header = auth_header,
        .accept = if (have_auth) asset_octet_accept else null,
        .debug_w = debug_w,
    }) catch |err| {
        try err_w.print("error: failed to download minisign sidecar '{s}': {}\n", .{ sidecar.name, err });
        try err_w.flush();
        return error.MinisignDownloadFailed;
    };

    const sidecar_bytes = blk: {
        var dir = try Dir.openDirAbsolute(io, cache_dir, .{});
        defer dir.close(io);
        // A `.minisig` is ~280 bytes; 64 KiB is generous and bounded.
        break :blk try dir.readFileAlloc(io, sidecar.name, allocator, Io.Limit.limited(64 * 1024));
    };
    defer allocator.free(sidecar_bytes);

    const sig = minisign.parseSignature(sidecar_bytes) catch |err| {
        try err_w.print("error: failed to parse minisign sidecar '{s}': {s}\n", .{ sidecar.name, @errorName(err) });
        try err_w.flush();
        return error.MinisignParseError;
    };

    minisign.verifyKeyId(pk, sig) catch {
        var sig_id_hex: [16]u8 = undefined;
        var pk_id_hex: [16]u8 = undefined;
        minisign.keyIdToHex(sig.key_id, &sig_id_hex);
        minisign.keyIdToHex(pk.key_id, &pk_id_hex);
        try err_w.print(
            "error: minisign key id mismatch for '{s}'\n  sidecar key: {s}\n  --minisign:  {s}\n",
            .{ asset_name, &sig_id_hex, &pk_id_hex },
        );
        try err_w.flush();
        return error.MinisignKeyIdMismatch;
    };

    var file = try Dir.openFileAbsolute(io, download_path, .{});
    defer file.close(io);
    minisign.verifyArtifact(io, file, pk, sig) catch |err| {
        try err_w.print(
            "error: minisign artifact signature does not verify for '{s}': {s}\n",
            .{ asset_name, @errorName(err) },
        );
        try err_w.flush();
        return error.MinisignSignatureMismatch;
    };

    minisign.verifyGlobal(pk, sig) catch |err| {
        try err_w.print(
            "error: minisign trusted-comment signature does not verify for '{s}': {s}\n",
            .{ asset_name, @errorName(err) },
        );
        try err_w.flush();
        return error.MinisignGlobalSigMismatch;
    };

    var key_hex: [16]u8 = undefined;
    minisign.keyIdToHex(pk.key_id, &key_hex);
    try w.print("verified minisign: key {s} (", .{&key_hex});
    try writeTrustedCommentFormatted(w, sig.trusted_comment);
    try w.writeAll(")\n");
    try w.flush();
    return .minisign_verified;
}

/// Print a minisign trusted comment, rewriting the leading `timestamp:<unix>`
/// field as an ISO-8601 datetime so humans can read it. Everything else is
/// emitted verbatim. If no `timestamp:` prefix is found, or the digits don't
/// parse, the comment is written unchanged.
fn writeTrustedCommentFormatted(w: *Writer, comment: []const u8) !void {
    const prefix = "timestamp:";
    const idx = std.mem.indexOf(u8, comment, prefix) orelse {
        try w.writeAll(comment);
        return;
    };
    const after = comment[idx + prefix.len ..];
    var end: usize = 0;
    while (end < after.len and after[end] >= '0' and after[end] <= '9') : (end += 1) {}
    if (end == 0) {
        try w.writeAll(comment);
        return;
    }
    const ts = std.fmt.parseInt(i64, after[0..end], 10) catch {
        try w.writeAll(comment);
        return;
    };
    var iso_buf: [20]u8 = undefined;
    const iso = authenticode.formatUnixTimeIso(ts, &iso_buf);
    try w.writeAll(comment[0..idx]);
    try w.writeAll(prefix);
    try w.writeAll(iso);
    try w.writeAll(after[end..]);
}

/// Result of `findAssetByName`. The `ambiguous` slice references entries in
/// the input `assets` array (so they live as long as the assets do), but the
/// slice itself is allocator-owned and the caller must free it.
pub const AssetMatch = union(enum) {
    /// Exactly one asset matched (exact-name or unique substring).
    one: Asset,
    /// No assets matched.
    none,
    /// Multiple assets substring-matched. Caller frees the slice.
    ambiguous: []const Asset,
};

/// Returns true if `name` is a verification/metadata sidecar (signature,
/// checksum, manifest, certificate, etc.) that accompanies a primary asset
/// rather than being a downloadable artifact itself. Used to exclude such
/// companions from substring name matching so that, e.g., `petstore-test`
/// resolves to `petstore-test.wasm` and not its `.ghr` / `.minisig` /
/// `.sigstore` siblings.
pub fn isSidecarAsset(name: []const u8) bool {
    const sidecar_suffixes = [_][]const u8{
        ".ghr",       ".minisig",    ".sig",        ".asc",
        ".pem",       ".pub",        ".gpg",        ".cert",
        ".crt",       ".bundle",     ".sigstore",   ".sigstore.json",
        ".sha256",    ".sha256sum",  ".sha256sums", ".sha512",
        ".sha512sum", ".sha512sums", ".md5",        ".md5sum",
        ".md5sums",   ".sha1",       ".sha1sum",
    };
    for (sidecar_suffixes) |s| {
        if (std.ascii.endsWithIgnoreCase(name, s)) return true;
    }
    return false;
}

/// Find a single asset by `name` using a two-stage match:
///   1. Case-sensitive exact name match — one match wins (sidecars included,
///      so a fully-qualified sidecar name still resolves).
///   2. Otherwise case-insensitive substring match over non-sidecar assets
///      only — one match wins, multiple → `.ambiguous`, zero → `.none`.
///      Verification/metadata sidecars (`.ghr`, `.minisig`, `.sigstore`, …)
///      are skipped so they never make an otherwise-unique match ambiguous.
pub fn findAssetByName(
    allocator: std.mem.Allocator,
    assets: []const Asset,
    name: []const u8,
) !AssetMatch {
    for (assets) |a| {
        if (std.mem.eql(u8, a.name, name)) return .{ .one = a };
    }

    const matches = try assetsContaining(allocator, assets, name);
    if (matches.len > 1) return .{ .ambiguous = matches };
    defer allocator.free(matches);
    return if (matches.len == 1) .{ .one = matches[0] } else .none;
}

/// The assets other than sidecars whose names contain `name`, ignoring case. The
/// returned slice is allocator-owned.
fn assetsContaining(
    allocator: std.mem.Allocator,
    assets: []const Asset,
    name: []const u8,
) ![]const Asset {
    var matches: std.ArrayListUnmanaged(Asset) = .empty;
    errdefer matches.deinit(allocator);
    for (assets) |a| {
        if (isSidecarAsset(a.name)) continue;
        if (containsIgnoreCase(a.name, name)) try matches.append(allocator, a);
    }
    return matches.toOwnedSlice(allocator);
}

/// Result of `selectAssetByName`. Slices are allocator-owned; free them with
/// `deinit`.
pub const NamedAsset = union(enum) {
    /// The selector named one asset (see `findAssetByName`).
    asset: Asset,
    /// The selector named a tool, and this is its build for the platform.
    tool: Asset,
    none,
    /// The selector named a tool that has no build for the platform.
    no_platform_build: []const Asset,
    ambiguous: []const Asset,

    pub fn deinit(self: NamedAsset, allocator: std.mem.Allocator) void {
        switch (self) {
            .asset, .tool, .none => {},
            .no_platform_build, .ambiguous => |list| allocator.free(list),
        }
    }
};

/// Resolve the `file` of an `owner/repo/file` source for this host. One asset
/// matching by name wins, exactly as `findAssetByName`. When several match and
/// `name` is a tool name (see `assetToolName`), select that tool's wasm module,
/// or its build for the host if `describeBuild` understands the asset name.
/// Anything uncertain stays ambiguous.
pub fn selectAssetByName(
    allocator: std.mem.Allocator,
    io: Io,
    assets: []const Asset,
    name: []const u8,
) !NamedAsset {
    return selectAssetByNameForKeywords(allocator, assets, name, namedToolPlatform(io));
}

/// The host platform for selecting a tool by name, which always considers libc.
fn namedToolPlatform(io: Io) PlatformKeywords {
    return .{
        .os = hostOsKeywords(),
        .arch = hostArchKeywords(),
        .libc = detectHostLibcCached(io),
    };
}

fn selectAssetByNameForKeywords(
    allocator: std.mem.Allocator,
    assets: []const Asset,
    name: []const u8,
    plat: PlatformKeywords,
) !NamedAsset {
    return switch (try findAssetByName(allocator, assets, name)) {
        .one => |a| .{ .asset = a },
        .none => .none,
        .ambiguous => |matches| selectToolForKeywords(allocator, assets, matches, name, plat),
    };
}

/// Select the tool called `name`, as `selectAssetByName` describes, from
/// `matches`, the result of `assetsContaining` for that name. Takes ownership of
/// `matches`, and never returns `.asset` or `.none`.
fn selectToolForKeywords(
    allocator: std.mem.Allocator,
    assets: []const Asset,
    matches: []const Asset,
    name: []const u8,
    plat: PlatformKeywords,
) !NamedAsset {
    var free_matches = true;
    defer if (free_matches) allocator.free(matches);

    const all_modules = try wasmModulesWithManifest(allocator, assets);
    defer allocator.free(all_modules);
    var modules: std.ArrayListUnmanaged(Asset) = .empty;
    defer modules.deinit(allocator);
    for (all_modules) |module| {
        if (std.ascii.eqlIgnoreCase(wasmBundleStem(module.name).?, name)) return .{ .tool = module };
        if (std.ascii.eqlIgnoreCase(assetToolName(module.name), name)) try modules.append(allocator, module);
    }
    if (modules.items.len == 1) return .{ .tool = modules.items[0] };
    if (modules.items.len > 1) return .{ .ambiguous = try modules.toOwnedSlice(allocator) };

    var builds: std.ArrayListUnmanaged(Asset) = .empty;
    defer builds.deinit(allocator);
    var best: ?Candidate = null;
    var version: ?[]const u8 = null;
    var uncertain = false;
    for (matches) |a| {
        const tool = assetToolName(a.name);
        if (!std.ascii.eqlIgnoreCase(tool, name)) continue;
        const build = describeBuild(a.name) orelse {
            uncertain = uncertain or (mentionsSystem(a.name[tool.len..], plat.os) and !describesBuilds(a.name));
            continue;
        };
        try builds.append(allocator, a);
        const rank = build.rankFor(plat) orelse continue;
        if (build.version) |described| {
            if (version != null and !sameVersion(version.?, described)) {
                free_matches = false;
                return .{ .ambiguous = matches };
            }
            version = described;
        }
        const candidate: Candidate = .{ .asset = a, .number = build.number, .rank = rank };
        if (best == null or candidate.beats(best.?)) best = candidate;
    }
    if (best) |chosen| {
        // `darwin_23` and `darwin_24` builds, for example, are equally good.
        for (builds.items) |a| {
            const build = describeBuild(a.name).?;
            const rank = build.rankFor(plat) orelse continue;
            const number = build.number orelse continue;
            if (rank == chosen.rank and !std.mem.eql(u8, number, chosen.number.?)) {
                free_matches = false;
                return .{ .ambiguous = matches };
            }
        }
        return .{ .tool = chosen.asset };
    }
    if (builds.items.len > 0 and !uncertain) return .{ .no_platform_build = try builds.toOwnedSlice(allocator) };
    free_matches = false;
    return .{ .ambiguous = matches };
}

/// True when the asset tells about builds instead of being one, as a checksum
/// list or an SBOM does.
fn describesBuilds(name: []const u8) bool {
    if (isChecksumFile(name)) return true;
    for ([_][]const u8{ ".txt", ".json", ".jsonl", ".xml", ".sbom", ".spdx", ".yml", ".yaml", ".md", ".b2", ".b3", ".proof", ".minisig2" }) |suffix| {
        if (std.ascii.endsWithIgnoreCase(name, suffix)) return true;
    }
    return false;
}

/// True when `description` mentions the host's operating system.
fn mentionsSystem(description: []const u8, plat_os: []const []const u8) bool {
    if (containsAnyBounded(description, plat_os)) return true;
    if (namesHost(plat_os, "macos") and containsTokenIgnoreCase(description, "mac")) return true;
    return namesHost(plat_os, "linux") and
        (containsAnyBounded(description, &linux_distros) or classifyAssetLibc(description) != .none);
}

const Candidate = struct {
    asset: Asset,
    number: ?[]const u8,
    rank: u8,

    fn beats(self: Candidate, other: Candidate) bool {
        if (self.rank != other.rank) return self.rank < other.rank;
        const format = archiveFormatBonus(self.asset.name);
        const other_format = archiveFormatBonus(other.asset.name);
        if (format != other_format) return format > other_format;
        return tieBreakPrefers(self.asset.name, other.asset.name);
    }
};

/// A tool's build, as its asset name describes it.
const Build = struct {
    os: BuildOs,
    arch: ?BuildArch = null,
    /// `arch` comes only from a word size, as in `linux64`.
    weak_arch: bool = false,
    libc: ?Libc = null,
    version: ?[]const u8 = null,
    /// A number other than the version, such as the `2_17` in `gnu-2-17` or a
    /// Debian revision.
    number: ?[]const u8 = null,
    is_linux_package: bool = false,

    /// How well the build suits the platform, lower being better, or null when
    /// it does not run there.
    fn rankFor(self: Build, plat: PlatformKeywords) ?u8 {
        const host_os: BuildOs = if (namesHost(plat.os, "linux"))
            .linux
        else if (namesHost(plat.os, "macos"))
            .macos
        else if (namesHost(plat.os, "windows"))
            .windows
        else
            return null;
        const host_arch: BuildArch = if (namesHost(plat.arch, "x86_64"))
            .x86_64
        else if (namesHost(plat.arch, "aarch64"))
            .aarch64
        else if (namesHost(plat.arch, "i386"))
            .x86
        else if (namesHost(plat.arch, "riscv64"))
            .riscv64
        else
            return null;
        if (self.os != host_os) return null;

        var rank: u8 = 0;
        if (self.arch) |arch| {
            if (arch == .any) rank += 32 else if (arch != host_arch) return null;
            if (self.weak_arch) rank += 16;
        } else {
            // Without an architecture, take a build as x86_64, except on macOS,
            // where one build can serve every Mac.
            if (host_os != .macos and host_arch != .x86_64) return null;
            rank += 32;
        }
        if (self.is_linux_package) rank += 8;
        if (host_os == .linux) switch (plat.libc orelse .gnu) {
            .gnu => rank += if (self.libc) |libc| switch (libc) {
                .gnu => 0,
                // Usually static, so it runs here too.
                .musl => 4,
            } else 2,
            .musl => rank += if (self.libc) |libc| switch (libc) {
                .gnu => return null,
                .musl => 0,
            } else if (self.is_linux_package)
                return null
            else
                2,
        };
        if (self.number != null) rank += 1;
        return rank;
    }
};

/// Read what `asset_name` says about a tool's build. Returns null unless ghr can
/// install the asset and every word after the tool's name is understood: a
/// version, or part of a platform that includes the operating system. Any other
/// word may name a variant (`cuda13.1`, `debug`, `installer`) that only the user
/// can choose.
fn describeBuild(asset_name: []const u8) ?Build {
    if (!isToolBuild(asset_name)) return null;
    const text = assetStem(asset_name)[assetToolName(asset_name).len..];

    var os: ?BuildOs = null;
    var arch: ?BuildArch = null;
    var weak_arch: ?BuildArch = null;
    var libc: ?Libc = null;
    var version: ?[]const u8 = null;
    var number: ?[]const u8 = null;
    var after_platform = false;
    var i: usize = 0;
    while (i < text.len) {
        if (std.mem.indexOfScalar(u8, "-_.", text[i]) != null) {
            i += 1;
            continue;
        }
        const rest = text[i..];
        if (platformWord(rest)) |word| {
            after_platform = true;
            if (word.os) |word_os| {
                // `linux-android` and `apple-ios` name the second system.
                if (os != null and os != word_os and os != .other and word_os != .other) return null;
                os = if (os == .other) .other else word_os;
            }
            if (word.arch) |word_arch| {
                const slot = if (word.weak_arch) &weak_arch else &arch;
                if (slot.* != null and slot.* != word_arch) return null;
                slot.* = word_arch;
            }
            if (word.libc) |word_libc| {
                if (libc != null and libc != word_libc) return null;
                libc = word_libc;
            }
            i += word.text.len;
            // The system's own version, as in `macos14` or `manylinux2014`.
            const digits = i;
            while (i < text.len and std.ascii.isDigit(text[i])) i += 1;
            if (i > digits) number = text[digits..i];
            if (i < text.len and std.mem.indexOfScalar(u8, "-_.", text[i]) == null) return null;
            continue;
        }
        const len = versionLen(rest) orelse return null;
        const word = rest[0..len];
        i += len;
        const is_number = for (word) |c| {
            if (!std.ascii.isDigit(c)) break false;
        } else true;
        if (is_number and (after_platform or version != null)) {
            number = word;
        } else if (version == null) {
            // `x86_64-v3` needs a newer CPU, and is not version 3.
            if (after_platform and std.mem.indexOfScalar(u8, word, '.') == null) return null;
            version = word;
        } else return null;
    }

    const is_linux_package = std.ascii.endsWithIgnoreCase(asset_name, ".deb") or
        std.ascii.endsWithIgnoreCase(asset_name, ".appimage");
    if (is_linux_package) {
        if (os != null and os != .linux) return null;
        os = .linux;
    } else if (std.ascii.endsWithIgnoreCase(asset_name, ".exe")) {
        if (os != null and os != .windows) return null;
        os = .windows;
    }
    return .{
        // A libc alone means Linux, as in `x86_64-musl`.
        .os = os orelse if (libc != null) .linux else return null,
        .arch = arch orelse weak_arch,
        .weak_arch = arch == null and weak_arch != null,
        .libc = libc,
        .version = version,
        .number = number,
        .is_linux_package = is_linux_package,
    };
}

/// True when `name` is an archive or executable that ghr can install, rather
/// than metadata about one (`.jsonl`) or a format it cannot extract (`.bz2`).
fn isToolBuild(name: []const u8) bool {
    if (!isInstallableAsset(name) or isWasmAssetName(name)) return false;
    // Squirrel's update list, as in `RELEASES-arm64-macos`.
    if (std.ascii.eqlIgnoreCase(assetToolName(name), "RELEASES")) return false;
    if (archive.detectFormat(name) != .unknown) return true;
    const dot = std.mem.lastIndexOfScalar(u8, name, '.') orelse return true;
    const extension = name[dot + 1 ..];
    if (extension.len == 0 or !std.ascii.isAlphabetic(extension[0])) return true;
    return std.ascii.eqlIgnoreCase(extension, "exe") or
        std.ascii.eqlIgnoreCase(extension, "appimage") or
        platformWord(extension) != null;
}

/// The length of the version that `text` starts with, such as
/// `3.15.3+20261215` in `3.15.3+20261215-aarch64`, with any prerelease part.
fn versionLen(text: []const u8) ?usize {
    if (!startsWithVersion(text)) return null;
    for (text, 0..) |c, end| switch (c) {
        '-', '_' => if (!startsWithPrerelease(text[end + 1 ..])) return end,
        '.' => if (platformWord(text[end + 1 ..]) != null or startsWithVariant(text[end + 1 ..])) return end,
        else => {},
    };
    return text.len;
}

/// True when `text` starts with a word that names a variant of a build, so that
/// `1.2.3.symbols` is not taken for a version. Other words can belong to one, as in
/// binaryen's `version_134.a`.
fn startsWithVariant(text: []const u8) bool {
    for ([_][]const u8{ "debug", "dbg", "pdb", "symbols", "src", "source", "sources", "sbom" }) |word| {
        if (beginsWithWord(text, word)) return true;
    }
    return false;
}

fn startsWithPrerelease(text: []const u8) bool {
    for ([_][]const u8{ "alpha", "beta", "rc", "pre", "preview", "dev", "nightly", "canary", "snapshot" }) |word| {
        if (beginsWithWord(text, word)) return true;
    }
    return false;
}

/// Compare versions by component, so that `v25.07.1` equals `25.7.1`.
fn sameVersion(a: []const u8, b: []const u8) bool {
    var a_parts = std.mem.splitAny(u8, std.mem.trimStart(u8, a, "vV"), ".+-_~");
    var b_parts = std.mem.splitAny(u8, std.mem.trimStart(u8, b, "vV"), ".+-_~");
    while (true) {
        const a_part = a_parts.next() orelse return b_parts.next() == null;
        const b_part = b_parts.next() orelse return false;
        if (std.mem.eql(u8, a_part, b_part)) continue;
        const a_number = std.fmt.parseInt(u64, a_part, 10) catch return false;
        const b_number = std.fmt.parseInt(u64, b_part, 10) catch return false;
        if (a_number != b_number) return false;
    }
}

/// Explain why `selected` did not yield an asset.
pub fn reportUnselectedAsset(
    err_w: *Writer,
    selected: NamedAsset,
    file: []const u8,
    owner: []const u8,
    repo: []const u8,
    tag: []const u8,
    assets: []const Asset,
) !void {
    const listed = switch (selected) {
        .asset, .tool => return,
        .none => listed: {
            try err_w.print("error: no asset matching '{s}' in {s}/{s}@{s}\n", .{ file, owner, repo, tag });
            try err_w.print("available assets:\n", .{});
            break :listed assets;
        },
        .no_platform_build => |builds| listed: {
            try err_w.print("error: {s}/{s}@{s} has no '{s}' build for this platform ({t}-{t})\n", .{
                owner, repo, tag, file, builtin.target.cpu.arch, builtin.target.os.tag,
            });
            try err_w.print("available builds:\n", .{});
            break :listed builds;
        },
        .ambiguous => |list| listed: {
            try err_w.print("error: '{s}' matches multiple assets in {s}/{s}@{s}:\n", .{ file, owner, repo, tag });
            break :listed list;
        },
    };
    for (listed) |a| try err_w.print("  {s}\n", .{a.name});
    try err_w.flush();
}

/// Lightweight pre-flight that inspects only the release's asset list
/// (no network, no disk) to decide whether the download is allowed to
/// proceed:
///
/// With no minisign key (or when minisign is skipped), the check passes
/// regardless of published sidecars. With a key, reject a missing sidecar
/// before downloading; full cryptographic verification happens on disk.
pub fn preflightVerification(
    assets: []const Asset,
    asset_name: []const u8,
    gates: VerifyGates,
    minisign_pubkey_b64: ?[]const u8,
    err_w: *Writer,
) !void {
    if (gates.shouldSkip(.minisign)) return;
    const key_b64 = minisign_pubkey_b64 orelse return;

    var views_buf: [256]minisign.AssetView = undefined;
    if (assets.len > views_buf.len) {
        // Releases with more than 256 assets are vanishingly rare; if we
        // ever hit one the caller can still rely on the post-download
        // check.
        return;
    }
    for (assets, 0..) |a, i| {
        views_buf[i] = .{ .name = a.name, .browser_download_url = a.browser_download_url };
    }
    const views = views_buf[0..assets.len];

    const sidecar_opt = minisign.findMinisigAsset(views, asset_name);

    _ = minisign.parsePublicKey(key_b64) catch |err| {
        try err_w.print(
            "error: minisign value is not a valid minisign public key ({s})\n",
            .{@errorName(err)},
        );
        try err_w.flush();
        return error.MinisignPubKeyParseError;
    };

    if (sidecar_opt == null) {
        try err_w.print(
            "error: a minisign key was supplied but no '{s}.minisig' sidecar is published in this release\n",
            .{asset_name},
        );
        try err_w.flush();
        return error.MinisignSidecarMissing;
    }
}

/// Errors propagate to the caller, which is responsible for deleting the
/// cached file and aborting (`install` exits, `download` reports and
/// removes the partial file).
pub fn verifyAssetOnDisk(
    allocator: std.mem.Allocator,
    io: Io,
    cache_dir: []const u8,
    assets: []const Asset,
    asset_name: []const u8,
    download_path: []const u8,
    debug_w: ?*Writer,
    auth_header: ?[]const u8,
    gates: VerifyGates,
    minisign_pubkey_b64: ?[]const u8,
    repository: ?attestation.Repository,
    w: *Writer,
    err_w: *Writer,
) !VerifyOutcome {
    return verifyAssetOnDiskForHost(
        allocator,
        io,
        cache_dir,
        assets,
        asset_name,
        download_path,
        debug_w,
        auth_header,
        gates,
        minisign_pubkey_b64,
        repository,
        auth.default_github_host,
        w,
        err_w,
    );
}

pub fn verifyAssetOnDiskForHost(
    allocator: std.mem.Allocator,
    io: Io,
    cache_dir: []const u8,
    assets: []const Asset,
    asset_name: []const u8,
    download_path: []const u8,
    debug_w: ?*Writer,
    auth_header: ?[]const u8,
    gates: VerifyGates,
    minisign_pubkey_b64: ?[]const u8,
    repository: ?attestation.Repository,
    github_host: []const u8,
    w: *Writer,
    err_w: *Writer,
) !VerifyOutcome {
    if (gates.skip_verify) {
        try w.print("note: verification skipped (--skip-verify)\n", .{});
        try w.flush();
        return .skipped;
    }

    const sha_outcome: VerifyOutcome = if (gates.shouldSkip(.checksum)) blk: {
        try w.print("note: checksum verification skipped (--skip-checksum)\n", .{});
        break :blk .no_verification;
    } else blk: {
        // Verify GitHub's built-in asset digest (inline in the release
        // JSON, no extra network request). Independently, if the release
        // also publishes a `.sha256` / `SHA256SUMS` sidecar, validate that
        // too — a published sidecar is never silently ignored. Both must
        // pass; the sidecar drives the reported outcome when present.
        const gh_outcome = try verifyDownloadedAssetGithubDigest(
            io,
            assets,
            asset_name,
            download_path,
            debug_w,
            w,
            err_w,
        );
        const sidecar_outcome = try verifyDownloadedAssetSha256(
            allocator,
            io,
            cache_dir,
            assets,
            asset_name,
            download_path,
            debug_w,
            auth_header,
            w,
            err_w,
        );
        break :blk if (sidecar_outcome == .sha256_verified) sidecar_outcome else gh_outcome;
    };

    const mini_outcome: VerifyOutcome = if (gates.skip_minisign) blk: {
        if (minisign_pubkey_b64 != null) {
            try w.print("note: minisign verification skipped (--skip-minisign)\n", .{});
        }
        break :blk .no_verification;
    } else try verifyDownloadedAssetMinisign(
        allocator,
        io,
        cache_dir,
        assets,
        asset_name,
        download_path,
        debug_w,
        auth_header,
        minisign_pubkey_b64,
        w,
        err_w,
    );

    const sig_outcome: VerifyOutcome = if (gates.shouldSkip(.sigstore)) blk: {
        try w.print("note: sigstore verification skipped (--skip-sigstore)\n", .{});
        break :blk .no_verification;
    } else try verifyDownloadedAssetSigstore(
        allocator,
        io,
        cache_dir,
        assets,
        asset_name,
        download_path,
        debug_w,
        auth_header,
        w,
        err_w,
    );

    const ac_outcome: VerifyOutcome = if (gates.shouldSkip(.authenticode)) blk: {
        try w.print("note: authenticode verification skipped (--skip-authenticode)\n", .{});
        break :blk .no_verification;
    } else try verifyDownloadedAssetAuthenticode(
        allocator,
        io,
        download_path,
        debug_w,
        w,
        err_w,
    );

    // Runs even when the sidecar above succeeded: the two forms are
    // independent, and a release can publish both.
    const att_outcome: VerifyOutcome = if (gates.shouldSkip(.attestation)) blk: {
        try w.print("note: github attestation verification skipped (--skip-attestation)\n", .{});
        break :blk .no_verification;
    } else try verifyDownloadedAssetAttestationForHost(
        allocator,
        io,
        repository,
        download_path,
        debug_w,
        auth_header,
        github_host,
        w,
        err_w,
    );

    const best = strongestOutcome(&.{
        att_outcome,
        sig_outcome,
        mini_outcome,
        ac_outcome,
        sha_outcome,
    });
    if (best != .no_verification) return best;

    try w.print("note: download is unverified (no checksum, minisign, sigstore, attestation, or authenticode)\n", .{});
    try w.flush();
    return .no_verification;
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

test {
    _ = @import("sigstore.zig");
    _ = @import("minisign.zig");
    _ = @import("authenticode.zig");
}

test "writeTrustedCommentFormatted rewrites unix timestamp as ISO" {
    var aw: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer aw.deinit();
    try writeTrustedCommentFormatted(
        &aw.writer,
        "timestamp:1780495437\tfile:ghr-0.5.0-dev.1-windows-x64.zip\tcommit:abc\ttag:v0.5.0-dev.1",
    );
    try std.testing.expectEqualStrings(
        "timestamp:2026-06-03T14:03:57Z\tfile:ghr-0.5.0-dev.1-windows-x64.zip\tcommit:abc\ttag:v0.5.0-dev.1",
        aw.written(),
    );
}

test "writeTrustedCommentFormatted passes through when timestamp is missing" {
    var aw: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer aw.deinit();
    const input = "file:msg.bin\thashed";
    try writeTrustedCommentFormatted(&aw.writer, input);
    try std.testing.expectEqualStrings(input, aw.written());
}

test "assetDownload prefers API url with octet-stream when authenticated" {
    const asset: Asset = .{
        .name = "tool-linux.tar.xz",
        .browser_download_url = "https://github.com/o/r/releases/download/v1/tool-linux.tar.xz",
        .url = "https://api.github.com/repos/o/r/releases/assets/123",
    };
    const authed = assetDownload(asset, true);
    try std.testing.expectEqualStrings("https://api.github.com/repos/o/r/releases/assets/123", authed.url);
    try std.testing.expectEqualStrings(asset_octet_accept, authed.accept.?);

    const anon = assetDownload(asset, false);
    try std.testing.expectEqualStrings(asset.browser_download_url, anon.url);
    try std.testing.expect(anon.accept == null);
}

test "parseGitHubReleaseUrlForHost and repositoryFromGitHubUrlForHost support custom hosts" {
    const allocator = std.testing.allocator;
    const rel = (try parseGitHubReleaseUrlForHost(
        allocator,
        "https://example.ghe.com/octocat/hello-world/releases/download/v0.1.0/readme.zip",
        "example.ghe.com",
    )).?;
    defer rel.deinit(allocator);
    try std.testing.expectEqualStrings("octocat", rel.owner);
    try std.testing.expectEqualStrings("hello-world", rel.repo);
    try std.testing.expectEqualStrings("v0.1.0", rel.tag);
    try std.testing.expectEqualStrings("readme.zip", rel.file);

    try std.testing.expect((try parseGitHubReleaseUrlForHost(
        allocator,
        "https://github.com/octocat/hello-world/releases/download/v0.1.0/readme.zip",
        "example.ghe.com",
    )) == null);

    const repo_html = repositoryFromGitHubUrlForHost(
        "https://example.ghe.com/octocat/hello-world/releases/tag/v0.1.0",
        "example.ghe.com",
    ).?;
    try std.testing.expectEqualStrings("octocat", repo_html.owner);
    try std.testing.expectEqualStrings("hello-world", repo_html.repo);

    const canonical = canonicalRepositoryForHost(.{
        .tag_name = "v0.1.0",
        .assets = &.{},
        .html_url = "https://example.ghe.com/octocat/hello-world/releases/tag/v0.1.0",
    }, "example.ghe.com").?;
    try std.testing.expectEqualStrings("octocat", canonical.owner);
    try std.testing.expectEqualStrings("hello-world", canonical.repo);
}

test "assetDownload falls back to browser url when API url is absent" {
    const asset: Asset = .{
        .name = "tool-linux.tar.xz",
        .browser_download_url = "https://github.com/o/r/releases/download/v1/tool-linux.tar.xz",
    };
    const r = assetDownload(asset, true);
    try std.testing.expectEqualStrings(asset.browser_download_url, r.url);
    try std.testing.expect(r.accept == null);
}

test "parseRepoSpec with tag" {
    const spec = try parseRepoSpec("ctaggart/pencil2d@v0.8.0-dev.1");
    try std.testing.expectEqualStrings("ctaggart", spec.owner);
    try std.testing.expectEqualStrings("pencil2d", spec.repo);
    try std.testing.expectEqualStrings("v0.8.0-dev.1", spec.tag.?);
}

test "parseRepoSpec without tag" {
    const spec = try parseRepoSpec("ctaggart/pencil2d");
    try std.testing.expectEqualStrings("ctaggart", spec.owner);
    try std.testing.expectEqualStrings("pencil2d", spec.repo);
    try std.testing.expect(spec.tag == null);
}

test "parseRepoSpec invalid" {
    try std.testing.expectError(error.InvalidSpec, parseRepoSpec("noslash"));
    try std.testing.expectError(error.InvalidSpec, parseRepoSpec("/repo"));
    try std.testing.expectError(error.InvalidSpec, parseRepoSpec("owner/"));
}

test "parseRepoSpecOwned: lowercases owner and repo, preserves tag case" {
    const sp = try parseRepoSpecOwned(std.testing.allocator, "AzureAD/Microsoft-Authentication-CLI@v0.9.6");
    defer sp.deinit();
    try std.testing.expectEqualStrings("azuread", sp.owner);
    try std.testing.expectEqualStrings("microsoft-authentication-cli", sp.repo);
    try std.testing.expectEqualStrings("v0.9.6", sp.tag.?);
}

test "parseRepoSpecOwned: already-lowercase passes through" {
    const sp = try parseRepoSpecOwned(std.testing.allocator, "ctaggart/ghr");
    defer sp.deinit();
    try std.testing.expectEqualStrings("ctaggart", sp.owner);
    try std.testing.expectEqualStrings("ghr", sp.repo);
    try std.testing.expect(sp.tag == null);
}

test "parseRepoSpecOwned: invalid spec error propagates" {
    try std.testing.expectError(error.InvalidSpec, parseRepoSpecOwned(std.testing.allocator, "noslash"));
}

test "classifySpecOrKey: plain spec without key" {
    const result = classifySpecOrKey("BurntSushi/ripgrep@14.1.1", &.{});
    try std.testing.expect(result == .spec);
    try std.testing.expectEqualStrings("BurntSushi/ripgrep@14.1.1", result.spec);
}

test "classifySpecOrKey: pubkey-shaped token after unkeyed spec" {
    const prior = [_]SpecWithKey{.{ .spec = "jedisct1/minisign@0.12" }};
    const key = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
    const result = classifySpecOrKey(key, &prior);
    try std.testing.expect(result == .key);
    try std.testing.expectEqualStrings(key, result.key);
}

test "classifySpecOrKey: pubkey with no prior spec is a lone key" {
    const key = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
    try std.testing.expect(classifySpecOrKey(key, &.{}) == .lone_key);
}

test "classifySpecOrKey: pubkey after already-keyed spec is a double key" {
    const prior = [_]SpecWithKey{.{
        .spec = "jedisct1/minisign@0.12",
        .key = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3",
    }};
    const second_key = "RWSGOq2NVecA2UPNdBUZykf1CCb147pkmdtYxgb3Ti+JO/wCYvhbAb/U";
    try std.testing.expect(classifySpecOrKey(second_key, &prior) == .double_key);
}

test "classifySpecOrKey: plain spec after keyed spec is still a spec" {
    const prior = [_]SpecWithKey{.{
        .spec = "jedisct1/minisign@0.12",
        .key = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3",
    }};
    const result = classifySpecOrKey("BurntSushi/ripgrep@14.1.1", &prior);
    try std.testing.expect(result == .spec);
    try std.testing.expectEqualStrings("BurntSushi/ripgrep@14.1.1", result.spec);
}

test "parseFileSpec with tag" {
    const fs = try parseFileSpec("owner/repo/asset.tar.gz@v1.2.3");
    try std.testing.expectEqualStrings("owner", fs.owner);
    try std.testing.expectEqualStrings("repo", fs.repo);
    try std.testing.expectEqualStrings("asset.tar.gz", fs.file);
    try std.testing.expectEqualStrings("v1.2.3", fs.tag.?);
}

test "parseFileSpec without tag" {
    const fs = try parseFileSpec("owner/repo/file.zip");
    try std.testing.expectEqualStrings("owner", fs.owner);
    try std.testing.expectEqualStrings("repo", fs.repo);
    try std.testing.expectEqualStrings("file.zip", fs.file);
    try std.testing.expect(fs.tag == null);
}

test "parseFileSpec with refs/tags style tag" {
    const fs = try parseFileSpec("owner/repo/asset@refs/tags/v1.0");
    try std.testing.expectEqualStrings("asset", fs.file);
    try std.testing.expectEqualStrings("refs/tags/v1.0", fs.tag.?);
}

test "parseFileSpec invalid" {
    try std.testing.expectError(error.InvalidSpec, parseFileSpec("owner/repo"));
    try std.testing.expectError(error.InvalidSpec, parseFileSpec("/repo/file"));
    try std.testing.expectError(error.InvalidSpec, parseFileSpec("owner//file"));
    try std.testing.expectError(error.InvalidSpec, parseFileSpec("owner/repo/"));
    try std.testing.expectError(error.InvalidSpec, parseFileSpec("owner/repo/file@"));
    try std.testing.expectError(error.InvalidSpec, parseFileSpec("owner/repo/."));
    try std.testing.expectError(error.InvalidSpec, parseFileSpec("owner/repo/.."));
    try std.testing.expectError(error.InvalidSpec, parseFileSpec("owner/repo/dir/file"));
}

test "parseGitHubReleaseUrl matches canonical download URL" {
    const a = std.testing.allocator;
    const parsed = (try parseGitHubReleaseUrl(a, "https://github.com/cli/cli/releases/download/v2.40.0/gh_2.40.0_linux_amd64.tar.gz")).?;
    defer parsed.deinit(a);
    try std.testing.expectEqualStrings("cli", parsed.owner);
    try std.testing.expectEqualStrings("cli", parsed.repo);
    try std.testing.expectEqualStrings("v2.40.0", parsed.tag);
    try std.testing.expectEqualStrings("gh_2.40.0_linux_amd64.tar.gz", parsed.file);
}

test "parseGitHubReleaseUrl decodes percent-escaped tag" {
    const a = std.testing.allocator;
    const parsed = (try parseGitHubReleaseUrl(a, "https://github.com/o/r/releases/download/v1.2%2Bbeta/asset.tgz")).?;
    defer parsed.deinit(a);
    try std.testing.expectEqualStrings("v1.2+beta", parsed.tag);
    try std.testing.expectEqualStrings("asset.tgz", parsed.file);
}

test "parseGitHubReleaseUrl preserves wasi-sdk style tag" {
    const a = std.testing.allocator;
    const parsed = (try parseGitHubReleaseUrl(a, "https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-25/wasi-sdk-25.0-x86_64-linux.tar.gz")).?;
    defer parsed.deinit(a);
    try std.testing.expectEqualStrings("wasi-sdk-25", parsed.tag);
}

test "parseGitHubReleaseUrl rejects non-download URLs" {
    const a = std.testing.allocator;
    try std.testing.expect((try parseGitHubReleaseUrl(a, "https://github.com/o/r/releases/tag/v1.0")) == null);
    try std.testing.expect((try parseGitHubReleaseUrl(a, "https://github.com/o/r/archive/refs/tags/v1.0.tar.gz")) == null);
    try std.testing.expect((try parseGitHubReleaseUrl(a, "https://raw.githubusercontent.com/o/r/main/file")) == null);
    try std.testing.expect((try parseGitHubReleaseUrl(a, "https://example.com/file.tar.gz")) == null);
    try std.testing.expect((try parseGitHubReleaseUrl(a, "not a url")) == null);
    try std.testing.expect((try parseGitHubReleaseUrl(a, "https://github.com/o/r/releases/download/v1.0/file/extra")) == null);
}

test "classifyArg recognises url, file_spec, repo_spec" {
    switch (try classifyArg("https://example.com/x.tgz")) {
        .url => |u| try std.testing.expectEqualStrings("https://example.com/x.tgz", u),
        else => try std.testing.expect(false),
    }
    switch (try classifyArg("owner/repo/file.tar.gz@v1")) {
        .file_spec => |fs| {
            try std.testing.expectEqualStrings("owner", fs.owner);
            try std.testing.expectEqualStrings("file.tar.gz", fs.file);
            try std.testing.expectEqualStrings("v1", fs.tag.?);
        },
        else => try std.testing.expect(false),
    }
    switch (try classifyArg("owner/repo@v1")) {
        .repo_spec => |rs| {
            try std.testing.expectEqualStrings("owner", rs.owner);
            try std.testing.expectEqualStrings("repo", rs.repo);
            try std.testing.expectEqualStrings("v1", rs.tag.?);
        },
        else => try std.testing.expect(false),
    }
    switch (try classifyArg("owner/repo")) {
        .repo_spec => |rs| try std.testing.expectEqualStrings("repo", rs.repo),
        else => try std.testing.expect(false),
    }
    try std.testing.expectError(error.InvalidSpec, classifyArg("noslash"));
    try std.testing.expectError(error.InvalidSpec, classifyArg(""));
}

test "containsIgnoreCase" {
    try std.testing.expect(containsIgnoreCase("pencil2d-Windows.zip", "windows"));
    try std.testing.expect(containsIgnoreCase("pencil2d-LINUX.tar.gz", "linux"));
    try std.testing.expect(!containsIgnoreCase("pencil2d-macos.zip", "windows"));
}

test "containsIgnoreCaseBounded enforces left word boundary" {
    try std.testing.expect(containsIgnoreCaseBounded("tool-win64.zip", "win"));
    try std.testing.expect(containsIgnoreCaseBounded("Win32.zip", "win"));
    try std.testing.expect(containsIgnoreCaseBounded("pc-windows-msvc.zip", "windows"));
    try std.testing.expect(!containsIgnoreCaseBounded("x86_64-apple-darwin.tar.gz", "win"));
    try std.testing.expect(!containsIgnoreCaseBounded("darwin.zip", "win"));
}

test "findBestAsset prefers windows over darwin" {
    const assets = [_]Asset{
        .{ .name = "ripgrep-15.1.0-x86_64-apple-darwin.tar.gz", .browser_download_url = "" },
        .{ .name = "ripgrep-15.1.0-x86_64-pc-windows-gnu.zip", .browser_download_url = "" },
        .{ .name = "ripgrep-15.1.0-x86_64-pc-windows-msvc.zip", .browser_download_url = "" },
    };
    const best = try findBestAssetForKeywords(&assets, .{
        .os = &.{ "windows", "win" },
        .arch = &.{ "x86_64", "x64", "amd64" },
    });
    try std.testing.expect(std.mem.indexOf(u8, best.name, "windows") != null);
}

test "isInstallableAsset" {
    try std.testing.expect(isInstallableAsset("foo.zip"));
    try std.testing.expect(isInstallableAsset("foo.tar.gz"));
    try std.testing.expect(isInstallableAsset("foo.tgz"));
    try std.testing.expect(isInstallableAsset("foo.TGZ"));
    try std.testing.expect(isInstallableAsset("foo.tar.xz"));
    try std.testing.expect(isInstallableAsset("foo.txz"));
    try std.testing.expect(isInstallableAsset("foo.TXZ"));
    try std.testing.expect(isInstallableAsset("foo.tar.zst"));
    try std.testing.expect(isInstallableAsset("foo.tzst"));
    try std.testing.expect(isInstallableAsset("foo.TZST"));
    try std.testing.expect(isInstallableAsset("foo.TAR.ZST"));
    try std.testing.expect(isInstallableAsset("foo.deb"));
    try std.testing.expect(isInstallableAsset("cosign-windows-amd64.exe"));
    try std.testing.expect(isInstallableAsset("tool.exe"));
    try std.testing.expect(isInstallableAsset("AzureAuth.EXE"));
    try std.testing.expect(isInstallableAsset("cosign-linux-amd64"));
    try std.testing.expect(isInstallableAsset("cosign-darwin-arm64"));
    try std.testing.expect(!isInstallableAsset("checksums.txt"));
    try std.testing.expect(!isInstallableAsset("foo.sha256"));
    try std.testing.expect(!isInstallableAsset("cosign-linux-amd64.sigstore.json"));
    try std.testing.expect(!isInstallableAsset("cosign-3.0.6-1.x86_64.rpm"));
    try std.testing.expect(!isInstallableAsset("cosign_3.0.6_aarch64.apk"));
    try std.testing.expect(!isInstallableAsset("release-cosign.pub"));
    // wasm modules are installable; the companion `.ghr` manifest is not.
    try std.testing.expect(isInstallableAsset("hello.wasm"));
    try std.testing.expect(isInstallableAsset("hello.wasm.gz"));
    try std.testing.expect(isInstallableAsset("hello.wasm.xz"));
    try std.testing.expect(isInstallableAsset("hello.wasm.zst"));
    try std.testing.expect(!isInstallableAsset("hello.wasm.ghr"));
}

test "findBestAsset prefers tar.zst over a bare binary" {
    const assets = [_]Asset{
        .{ .name = "tool-linux-amd64", .browser_download_url = "" },
        .{ .name = "tool-linux-amd64.tar.zst", .browser_download_url = "" },
    };
    const best = try findBestAssetForKeywords(&assets, .{
        .os = &.{"linux"},
        .arch = &.{ "amd64", "x86_64" },
    });
    try std.testing.expectEqualStrings("tool-linux-amd64.tar.zst", best.name);
}

test "isWasmAssetName, wasmBundleStem, and findGhrManifestAsset" {
    try std.testing.expect(isWasmAssetName("hello.wasm"));
    try std.testing.expect(isWasmAssetName("hello.wasm.gz"));
    try std.testing.expect(isWasmAssetName("hello.wasm.xz"));
    try std.testing.expect(isWasmAssetName("hello.wasm.zst"));
    try std.testing.expect(!isWasmAssetName("hello.wasm.ghr"));
    try std.testing.expect(!isWasmAssetName("tool.tar.gz"));
    try std.testing.expect(!isWasmAssetName("tool.tar.zst"));

    try std.testing.expectEqualStrings("hello", wasmAssetStem("hello.wasm").?);
    try std.testing.expectEqualStrings("hello", wasmAssetStem("hello.wasm.gz").?);
    try std.testing.expectEqualStrings("hello", wasmAssetStem("hello.wasm.xz").?);
    try std.testing.expectEqualStrings("hello", wasmAssetStem("hello.wasm.zst").?);
    try std.testing.expectEqualStrings("a.b", wasmAssetStem("sub/dir/a.b.wasm.zst").?);
    try std.testing.expect(wasmAssetStem("hello.wasm.ghr") == null);
    try std.testing.expect(wasmAssetStem("wazig.tar.zst") == null);

    try std.testing.expectEqualStrings("wazig", wasmBundleStem("wazig.tar.zst").?);
    try std.testing.expectEqualStrings("wazig", wasmBundleStem("wazig.tzst").?);
    try std.testing.expectEqualStrings("wazig", wasmBundleStem("wazig.TZST").?);
    try std.testing.expectEqualStrings("wazig", wasmBundleStem("wazig.tar.xz").?);
    try std.testing.expectEqualStrings("wazig", wasmBundleStem("wazig.txz").?);
    try std.testing.expectEqualStrings("wazig", wasmBundleStem("wazig.TXZ").?);
    try std.testing.expectEqualStrings("wazig", wasmBundleStem("wazig.tar.gz").?);
    try std.testing.expectEqualStrings("wazig", wasmBundleStem("wazig.tgz").?);
    try std.testing.expectEqualStrings("wazig", wasmBundleStem("wazig.TGZ").?);
    try std.testing.expectEqualStrings("wazig", wasmBundleStem("wazig.zip").?);
    try std.testing.expectEqualStrings("wazig", wasmBundleStem("wazig.ZIP").?);
    try std.testing.expectEqualStrings("hello", wasmBundleStem("hello.wasm.zst").?);
    // `.wasm*` remains strictly lowercase case-sensitive per install_state invariants.
    try std.testing.expect(wasmBundleFormatRank("hello.WASM") == null);
    try std.testing.expect(wasmBundleFormatRank("hello.WASM.ZST") == null);
    try std.testing.expect(wasmBundleStem("hello.WASM") == null);
    try std.testing.expect(wasmBundleStem("hello.WASM.ZST") == null);
    try std.testing.expectEqual(@as(?u8, 8), wasmBundleFormatRank("wazig.tzst"));
    try std.testing.expectEqual(@as(?u8, 8), wasmBundleFormatRank("wazig.TZST"));
    try std.testing.expectEqual(@as(?u8, 7), wasmBundleFormatRank("wazig.txz"));
    try std.testing.expectEqual(@as(?u8, 7), wasmBundleFormatRank("wazig.TXZ"));
    try std.testing.expectEqual(@as(?u8, 6), wasmBundleFormatRank("wazig.tgz"));
    try std.testing.expectEqual(@as(?u8, 6), wasmBundleFormatRank("wazig.TGZ"));

    const assets = [_]Asset{
        .{ .name = "hello.wasm", .browser_download_url = "u1" },
        .{ .name = "hello.wasm.ghr", .browser_download_url = "u2" },
        .{ .name = "hello.wasm.zst", .browser_download_url = "u4" },
        .{ .name = "hello.wasm.zst.ghr", .browser_download_url = "u5" },
        .{ .name = "wazig.tar.zst", .browser_download_url = "u6" },
        .{ .name = "wazig.tar.zst.ghr", .browser_download_url = "u7" },
        .{ .name = "hello.wasm.minisig", .browser_download_url = "u3" },
    };
    const found = findGhrManifestAsset(&assets, "hello.wasm") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("hello.wasm.ghr", found.name);
    const found_zst = findGhrManifestAsset(&assets, "hello.wasm.zst") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("hello.wasm.zst.ghr", found_zst.name);
    const found_tar_zst = findGhrManifestAsset(&assets, "wazig.tar.zst") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("wazig.tar.zst.ghr", found_tar_zst.name);
    // Exact `<asset.name>.ghr` match is required; `hello.wasm.xz` does NOT fall back to `hello.wasm.ghr`.
    try std.testing.expect(findGhrManifestAsset(&assets, "hello.wasm.xz") == null);
    try std.testing.expect(findGhrManifestAsset(&assets, "hello.wasm.gz") == null);
    try std.testing.expect(findGhrManifestAsset(&assets, "missing.wasm") == null);
    try std.testing.expect(findGhrManifestAsset(&assets, "missing.wasm.zst") == null);

    try std.testing.expect(isWasmReleaseAsset(&assets, "hello.wasm"));
    try std.testing.expect(isWasmReleaseAsset(&assets, "hello.wasm.zst"));
    try std.testing.expect(isWasmReleaseAsset(&assets, "wazig.tar.zst"));
    try std.testing.expect(!isWasmReleaseAsset(&assets, "native-linux-x86_64.tar.zst"));
}

test "wasmModulesWithManifest returns every wasm that ships a .ghr" {
    const a = std.testing.allocator;
    const assets = [_]Asset{
        .{ .name = "petstore.wasm", .browser_download_url = "u1" },
        .{ .name = "petstore.wasm.ghr", .browser_download_url = "u2" },
        .{ .name = "petstore.wasm.minisig", .browser_download_url = "u3" },
        .{ .name = "petstore-test.wasm", .browser_download_url = "u4" },
        .{ .name = "petstore-test.wasm.ghr", .browser_download_url = "u5" },
        .{ .name = "wazig.tar.zst", .browser_download_url = "u7" },
        .{ .name = "wazig.tar.zst.ghr", .browser_download_url = "u8" },
        // A wasm or archive without a companion manifest is skipped.
        .{ .name = "orphan.wasm", .browser_download_url = "u6" },
        .{ .name = "native.tar.zst", .browser_download_url = "u9" },
    };
    const mods = try wasmModulesWithManifest(a, &assets);
    defer a.free(mods);
    try std.testing.expectEqual(@as(usize, 3), mods.len);
    try std.testing.expectEqualStrings("petstore.wasm", mods[0].name);
    try std.testing.expectEqualStrings("petstore-test.wasm", mods[1].name);
    try std.testing.expectEqualStrings("wazig.tar.zst", mods[2].name);
}

test "wasmModulesWithManifest deduplicates by stem preferring .tar.zst > .wasm.zst > .wasm.xz > .wasm.gz > .wasm" {
    const a = std.testing.allocator;
    const assets = [_]Asset{
        .{ .name = "alpha.wasm", .browser_download_url = "a1" },
        .{ .name = "alpha.wasm.ghr", .browser_download_url = "ag1" },
        .{ .name = "alpha.wasm.gz", .browser_download_url = "a2" },
        .{ .name = "alpha.wasm.gz.ghr", .browser_download_url = "ag2" },
        .{ .name = "alpha.wasm.zst", .browser_download_url = "a4" },
        .{ .name = "alpha.wasm.zst.ghr", .browser_download_url = "ag4" },
        .{ .name = "alpha.wasm.xz", .browser_download_url = "a3" },
        .{ .name = "alpha.wasm.xz.ghr", .browser_download_url = "ag3" },
        .{ .name = "beta.wasm.xz", .browser_download_url = "b3" },
        .{ .name = "beta.wasm.xz.ghr", .browser_download_url = "bg3" },
        .{ .name = "beta.wasm.gz", .browser_download_url = "b2" },
        .{ .name = "beta.wasm.gz.ghr", .browser_download_url = "bg2" },
        .{ .name = "gamma.wasm.gz", .browser_download_url = "g2" },
        .{ .name = "gamma.wasm.gz.ghr", .browser_download_url = "gg2" },
        .{ .name = "gamma.wasm", .browser_download_url = "g1" },
        .{ .name = "gamma.wasm.ghr", .browser_download_url = "gg1" },
        .{ .name = "wazig.wasm.zst", .browser_download_url = "w1" },
        .{ .name = "wazig.wasm.zst.ghr", .browser_download_url = "wg1" },
        .{ .name = "wazig.tar.zst", .browser_download_url = "w2" },
        .{ .name = "wazig.tar.zst.ghr", .browser_download_url = "wg2" },
        .{ .name = "orphan.wasm.zst", .browser_download_url = "oz" },
    };
    const mods = try wasmModulesWithManifest(a, &assets);
    defer a.free(mods);
    try std.testing.expectEqual(@as(usize, 4), mods.len);
    try std.testing.expectEqualStrings("alpha.wasm.zst", mods[0].name);
    try std.testing.expectEqualStrings("beta.wasm.xz", mods[1].name);
    try std.testing.expectEqualStrings("gamma.wasm.gz", mods[2].name);
    try std.testing.expectEqualStrings("wazig.tar.zst", mods[3].name);
}

test "wasmModulesWithManifest ranks .tzst > .txz > .tgz and breaks .tar.* vs .t* ties deterministically" {
    const a = std.testing.allocator;
    const assets_short = [_]Asset{
        .{ .name = "mod.tgz", .browser_download_url = "u1" },
        .{ .name = "mod.tgz.ghr", .browser_download_url = "u2" },
        .{ .name = "mod.tzst", .browser_download_url = "u3" },
        .{ .name = "mod.tzst.ghr", .browser_download_url = "u4" },
        .{ .name = "mod.txz", .browser_download_url = "u5" },
        .{ .name = "mod.txz.ghr", .browser_download_url = "u6" },
    };
    const mods_short = try wasmModulesWithManifest(a, &assets_short);
    defer a.free(mods_short);
    try std.testing.expectEqual(@as(usize, 1), mods_short.len);
    try std.testing.expectEqualStrings("mod.tzst", mods_short[0].name);

    const long_first = [_]Asset{
        .{ .name = "wazig.tar.zst", .browser_download_url = "l1" },
        .{ .name = "wazig.tar.zst.ghr", .browser_download_url = "l2" },
        .{ .name = "wazig.tzst", .browser_download_url = "s1" },
        .{ .name = "wazig.tzst.ghr", .browser_download_url = "s2" },
    };
    const short_first = [_]Asset{
        .{ .name = "wazig.tzst", .browser_download_url = "s1" },
        .{ .name = "wazig.tzst.ghr", .browser_download_url = "s2" },
        .{ .name = "wazig.tar.zst", .browser_download_url = "l1" },
        .{ .name = "wazig.tar.zst.ghr", .browser_download_url = "l2" },
    };
    const m1 = try wasmModulesWithManifest(a, &long_first);
    defer a.free(m1);
    const m2 = try wasmModulesWithManifest(a, &short_first);
    defer a.free(m2);
    try std.testing.expectEqual(@as(usize, 1), m1.len);
    try std.testing.expectEqual(@as(usize, 1), m2.len);
    try std.testing.expectEqualStrings("wazig.tzst", m1[0].name);
    try std.testing.expectEqualStrings("wazig.tzst", m2[0].name);
}

test "wasmModulesWithManifest empty when no wasm modules" {
    const a = std.testing.allocator;
    const assets = [_]Asset{
        .{ .name = "tool-linux-amd64.tar.gz", .browser_download_url = "" },
        .{ .name = "tool-linux-amd64.tar.gz.sha256", .browser_download_url = "" },
    };
    const mods = try wasmModulesWithManifest(a, &assets);
    defer a.free(mods);
    try std.testing.expectEqual(@as(usize, 0), mods.len);
}

test "findBestAsset selects the lone wasm module over its sidecars and prefers .wasm.zst > .wasm.xz > .wasm.gz > .wasm" {
    const assets = [_]Asset{
        .{ .name = "hello.wasm", .browser_download_url = "" },
        .{ .name = "hello.wasm.ghr", .browser_download_url = "" },
        .{ .name = "hello.wasm.minisig", .browser_download_url = "" },
    };
    const best = try findBestAssetForKeywords(&assets, .{
        .os = &.{"linux"},
        .arch = &.{ "x86_64", "x64", "amd64" },
    });
    try std.testing.expectEqualStrings("hello.wasm", best.name);

    const multi = [_]Asset{
        .{ .name = "hello.wasm", .browser_download_url = "" },
        .{ .name = "hello.wasm.gz", .browser_download_url = "" },
        .{ .name = "hello.wasm.xz", .browser_download_url = "" },
        .{ .name = "hello.wasm.zst", .browser_download_url = "" },
        .{ .name = "hello.wasm.ghr", .browser_download_url = "" },
    };
    const best_multi = try findBestAssetForKeywords(&multi, .{
        .os = &.{"linux"},
        .arch = &.{ "x86_64", "x64", "amd64" },
    });
    try std.testing.expectEqualStrings("hello.wasm.zst", best_multi.name);
}

test "findBestAsset selects cosign exe for Windows" {
    const assets = [_]Asset{
        .{ .name = "cosign-darwin-amd64", .browser_download_url = "" },
        .{ .name = "cosign-darwin-amd64.sigstore.json", .browser_download_url = "" },
        .{ .name = "cosign-linux-amd64", .browser_download_url = "" },
        .{ .name = "cosign-linux-amd64.sigstore.json", .browser_download_url = "" },
        .{ .name = "cosign-windows-amd64.exe", .browser_download_url = "" },
        .{ .name = "cosign-windows-amd64.exe.sigstore.json", .browser_download_url = "" },
        .{ .name = "cosign_checksums.txt", .browser_download_url = "" },
        .{ .name = "release-cosign.pub", .browser_download_url = "" },
    };
    const best = try findBestAssetForKeywords(&assets, .{
        .os = &.{ "windows", "win" },
        .arch = &.{ "x86_64", "x64", "amd64" },
    });
    try std.testing.expectEqualStrings("cosign-windows-amd64.exe", best.name);
}

test "findBestAsset prefers plain archive over c-api variant" {
    const assets = [_]Asset{
        .{ .name = "wasmtime-v44.0.0-aarch64-linux-c-api.tar.xz", .browser_download_url = "" },
        .{ .name = "wasmtime-v44.0.0-aarch64-linux-min.tar.xz", .browser_download_url = "" },
        .{ .name = "wasmtime-v44.0.0-aarch64-linux.tar.xz", .browser_download_url = "" },
        .{ .name = "wasmtime-v44.0.0-x86_64-linux.tar.xz", .browser_download_url = "" },
    };
    const best = try findBestAssetForKeywords(&assets, .{
        .os = &.{"linux"},
        .arch = &.{ "aarch64", "arm64" },
    });
    try std.testing.expectEqualStrings("wasmtime-v44.0.0-aarch64-linux.tar.xz", best.name);
}

test "findBestAsset picks manylinux over distro-tagged and static WasmEdge variants" {
    const assets = [_]Asset{
        .{ .name = "WasmEdge-0.16.2-manylinux_2_28_aarch64.tar.gz", .browser_download_url = "" },
        .{ .name = "WasmEdge-0.16.2-alpine3.23_aarch64_static.tar.gz", .browser_download_url = "" },
        .{ .name = "WasmEdge-0.16.2-debian11_aarch64_static.tar.gz", .browser_download_url = "" },
        .{ .name = "WasmEdge-0.16.2-ubuntu20.04_aarch64.tar.gz", .browser_download_url = "" },
        .{ .name = "WasmEdge-plugin-wasi_nn-ggml-0.16.2-manylinux_2_28_aarch64.tar.gz", .browser_download_url = "" },
        .{ .name = "WasmEdge-0.16.2-aarch64.rpm", .browser_download_url = "" },
    };
    const best = try findBestAssetForKeywords(&assets, .{
        .os = &.{"linux"},
        .arch = &.{ "aarch64", "arm64" },
    });
    try std.testing.expectEqualStrings("WasmEdge-0.16.2-manylinux_2_28_aarch64.tar.gz", best.name);
}

test "findBestAsset rejects linux-android on Linux host" {
    const assets = [_]Asset{
        .{ .name = "wash-aarch64-linux-android", .browser_download_url = "" },
        .{ .name = "wash-aarch64-unknown-linux-musl", .browser_download_url = "" },
        .{ .name = "wash-x86_64-unknown-linux-musl", .browser_download_url = "" },
        .{ .name = "wash-aarch64-apple-darwin", .browser_download_url = "" },
    };
    const best = try findBestAssetForKeywords(&assets, .{
        .os = &.{"linux"},
        .arch = &.{ "aarch64", "arm64" },
    });
    try std.testing.expectEqualStrings("wash-aarch64-unknown-linux-musl", best.name);
}

test "findBestAsset tie-break prefers shorter name" {
    const assets = [_]Asset{
        .{ .name = "tool-x86_64-linux-extra.tar.gz", .browser_download_url = "" },
        .{ .name = "tool-x86_64-linux.tar.gz", .browser_download_url = "" },
    };
    const best = try findBestAssetForKeywords(&assets, .{
        .os = &.{"linux"},
        .arch = &.{ "x86_64", "x64", "amd64" },
    });
    try std.testing.expectEqualStrings("tool-x86_64-linux.tar.gz", best.name);
}

test "isWrongPlatform basics" {
    const linux_os: []const []const u8 = &.{"linux"};
    try std.testing.expect(isWrongPlatform("wash-aarch64-linux-android", linux_os));
    try std.testing.expect(isWrongPlatform("tool-wasm32-wasi.tar.gz", linux_os));
    try std.testing.expect(isWrongPlatform("tool-x86_64-apple-darwin.tar.gz", linux_os));
    try std.testing.expect(isWrongPlatform("azureauth-0.9.6-win-arm64.zip", linux_os));
    try std.testing.expect(!isWrongPlatform("tool-x86_64-unknown-linux-gnu.tar.gz", linux_os));
    try std.testing.expect(!isWrongPlatform("tool-aarch64-linux.tar.xz", linux_os));

    const win_os: []const []const u8 = &.{ "windows", "win" };
    try std.testing.expect(isWrongPlatform("tool-x86_64-apple-darwin.tar.gz", win_os));
    try std.testing.expect(isWrongPlatform("tool-x86_64-unknown-linux-gnu.tar.gz", win_os));
    try std.testing.expect(!isWrongPlatform("tool-x86_64-pc-windows-msvc.zip", win_os));
}

test "isForeignArch basics" {
    const aarch64_arch: []const []const u8 = &.{ "aarch64", "arm64" };
    try std.testing.expect(isForeignArch("lunatic-linux-amd64.tar.gz", aarch64_arch));
    try std.testing.expect(isForeignArch("wavm-nightly-linux-x64.tar.gz", aarch64_arch));
    try std.testing.expect(isForeignArch("tool-x86_64-unknown-linux-gnu.tar.gz", aarch64_arch));
    try std.testing.expect(isForeignArch("tool-i686-linux.tar.gz", aarch64_arch));
    try std.testing.expect(!isForeignArch("tool-aarch64-linux.tar.xz", aarch64_arch));
    try std.testing.expect(!isForeignArch("wash-aarch64-unknown-linux-musl", aarch64_arch));
    try std.testing.expect(!isForeignArch("lunatic-macos-universal.tar.gz", aarch64_arch));
    try std.testing.expect(!isForeignArch("tool.tar.gz", aarch64_arch));
    try std.testing.expect(!isForeignArch("tool-x86_64-and-aarch64.tar.gz", aarch64_arch));

    const x86_64_arch: []const []const u8 = &.{ "x86_64", "x64", "amd64" };
    try std.testing.expect(isForeignArch("tool-aarch64-linux.tar.xz", x86_64_arch));
    try std.testing.expect(isForeignArch("tool-arm64-linux.tar.gz", x86_64_arch));
    try std.testing.expect(isForeignArch("tool-armv7l.tar.gz", x86_64_arch));
    try std.testing.expect(!isForeignArch("tool-x86_64-linux.tar.gz", x86_64_arch));
    try std.testing.expect(!isForeignArch("lunatic-linux-amd64.tar.gz", x86_64_arch));

    try std.testing.expect(!isForeignArch("tool-linux64.tar.gz", aarch64_arch));

    const empty: []const []const u8 = &.{};
    try std.testing.expect(!isForeignArch("tool-x86_64-linux.tar.gz", empty));
}

test "isForeignArch handles riscv64 (issue #116)" {
    const x86_64_arch: []const []const u8 = &.{ "x86_64", "x64", "amd64" };
    const riscv64_arch: []const []const u8 = &.{ "riscv64gc", "riscv64" };
    // A riscv64 asset is foreign on an x86_64 host (riscv64gc matches riscv64).
    try std.testing.expect(isForeignArch("rustup-riscv64gc-unknown-linux-gnu.tar.gz", x86_64_arch));
    // An x86_64 / aarch64 asset is foreign on a riscv64 host.
    try std.testing.expect(isForeignArch("rustup-x86_64-unknown-linux-gnu.tar.gz", riscv64_arch));
    try std.testing.expect(isForeignArch("rustup-aarch64-unknown-linux-gnu.tar.gz", riscv64_arch));
    // The native riscv64 asset is not foreign on a riscv64 host.
    try std.testing.expect(!isForeignArch("rustup-riscv64gc-unknown-linux-gnu.tar.gz", riscv64_arch));
}

test "findBestAsset selects riscv64 build on riscv64 host (issue #116)" {
    const assets = [_]Asset{
        .{ .name = "rustup-1.29.0-x86_64-unknown-linux-gnu.tar.gz", .browser_download_url = "" },
        .{ .name = "rustup-1.29.0-aarch64-unknown-linux-gnu.tar.gz", .browser_download_url = "" },
        .{ .name = "rustup-1.29.0-riscv64gc-unknown-linux-gnu.tar.gz", .browser_download_url = "" },
    };
    const best = try findBestAssetForKeywords(&assets, .{
        .os = &.{"linux"},
        .arch = &.{ "riscv64gc", "riscv64" },
        .libc = .gnu,
    });
    try std.testing.expectEqualStrings("rustup-1.29.0-riscv64gc-unknown-linux-gnu.tar.gz", best.name);
}

test "libcBonus rewards matching libc, softly penalizes explicit mismatch, and keeps unmarked neutral (issue #116, #264)" {
    // No host libc, or no libc marker in the name: neutral.
    try std.testing.expectEqual(@as(i32, 0), libcBonus("tool-x86_64-unknown-linux-gnu.tar.gz", null));
    try std.testing.expectEqual(@as(i32, 0), libcBonus("tool-linux-x64.tar.gz", .gnu));
    try std.testing.expectEqual(@as(i32, 0), libcBonus("tool-linux-x64.tar.gz", .musl));
    // Matching libc is rewarded (+3); explicit opposite libc gets a mild (-2) penalty.
    try std.testing.expectEqual(@as(i32, 3), libcBonus("tool-x86_64-unknown-linux-gnu.tar.gz", .gnu));
    try std.testing.expectEqual(@as(i32, -2), libcBonus("tool-x86_64-unknown-linux-gnu.tar.gz", .musl));
    try std.testing.expectEqual(@as(i32, 3), libcBonus("WasmEdge-0.16.2-manylinux_2_28_aarch64.tar.gz", .gnu));
    try std.testing.expectEqual(@as(i32, -2), libcBonus("WasmEdge-0.16.2-manylinux_2_28_aarch64.tar.gz", .musl));
    try std.testing.expectEqual(@as(i32, 3), libcBonus("tool-glibc2.28-x86_64.tar.gz", .gnu));
    try std.testing.expectEqual(@as(i32, 3), libcBonus("tool-x86_64-unknown-linux-musl.tar.gz", .musl));
    try std.testing.expectEqual(@as(i32, -2), libcBonus("tool-x86_64-unknown-linux-musl.tar.gz", .gnu));
    try std.testing.expectEqual(@as(i32, 3), libcBonus("wheel-musllinux_1_2_aarch64.tar.gz", .musl));
    try std.testing.expectEqual(@as(i32, -2), libcBonus("wheel-musllinux_1_2_aarch64.tar.gz", .gnu));
    // Prefix words like "gnuplot" must not false-match the "gnu" token.
    try std.testing.expectEqual(@as(i32, 3), libcBonus("gnuplot-linux-x64-musl.tar.gz", .musl));
    try std.testing.expectEqual(@as(i32, 0), libcBonus("gnuplot-linux-x64.tar.gz", .gnu));
}

test "findBestAsset selects unmarked glibc over -musl and -profile/-baseline for oven-sh/bun (issue #264)" {
    const assets = [_]Asset{
        .{ .name = "bun-darwin-aarch64.zip", .browser_download_url = "" },
        .{ .name = "bun-linux-aarch64-android.zip", .browser_download_url = "" },
        .{ .name = "bun-linux-aarch64-musl-profile.zip", .browser_download_url = "" },
        .{ .name = "bun-linux-aarch64-musl.zip", .browser_download_url = "" },
        .{ .name = "bun-linux-aarch64-profile.zip", .browser_download_url = "" },
        .{ .name = "bun-linux-aarch64.zip", .browser_download_url = "" },
        .{ .name = "bun-linux-x64-baseline-profile.zip", .browser_download_url = "" },
        .{ .name = "bun-linux-x64-baseline.zip", .browser_download_url = "" },
        .{ .name = "bun-linux-x64-musl-baseline.zip", .browser_download_url = "" },
        .{ .name = "bun-linux-x64-musl-profile.zip", .browser_download_url = "" },
        .{ .name = "bun-linux-x64-musl.zip", .browser_download_url = "" },
        .{ .name = "bun-linux-x64-profile.zip", .browser_download_url = "" },
        .{ .name = "bun-linux-x64.zip", .browser_download_url = "" },
        .{ .name = "bun-windows-x64.zip", .browser_download_url = "" },
        .{ .name = "SHASUMS256.txt", .browser_download_url = "" },
        .{ .name = "SHASUMS256.txt.asc", .browser_download_url = "" },
    };
    const aarch64_arch: []const []const u8 = &.{ "aarch64", "arm64" };
    const x86_64_arch: []const []const u8 = &.{ "x86_64", "x64", "amd64" };

    const gnu_arm = try findBestAssetForKeywords(&assets, .{
        .os = &.{"linux"},
        .arch = aarch64_arch,
        .libc = .gnu,
    });
    try std.testing.expectEqualStrings("bun-linux-aarch64.zip", gnu_arm.name);

    const musl_arm = try findBestAssetForKeywords(&assets, .{
        .os = &.{"linux"},
        .arch = aarch64_arch,
        .libc = .musl,
    });
    try std.testing.expectEqualStrings("bun-linux-aarch64-musl.zip", musl_arm.name);

    const gnu_x64 = try findBestAssetForKeywords(&assets, .{
        .os = &.{"linux"},
        .arch = x86_64_arch,
        .libc = .gnu,
    });
    try std.testing.expectEqualStrings("bun-linux-x64.zip", gnu_x64.name);

    const musl_x64 = try findBestAssetForKeywords(&assets, .{
        .os = &.{"linux"},
        .arch = x86_64_arch,
        .libc = .musl,
    });
    try std.testing.expectEqualStrings("bun-linux-x64-musl.zip", musl_x64.name);

    const checksum = findChecksumAsset(&assets, "bun-linux-aarch64.zip") orelse return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings("SHASUMS256.txt", checksum.name);
}

test "findBestAsset selects unmarked glibc ghr archive on glibc host and linux-musl on musl host (issue #264)" {
    const assets = [_]Asset{
        .{ .name = "ghr-0.10.4-linux-arm64.tar.gz", .browser_download_url = "" },
        .{ .name = "ghr-0.10.4-linux-arm64.tar.gz.minisig", .browser_download_url = "" },
        .{ .name = "ghr-0.10.4-linux-arm64.tar.gz.sigstore.json", .browser_download_url = "" },
        .{ .name = "ghr-0.10.4-linux-musl-arm64.tar.gz", .browser_download_url = "" },
        .{ .name = "ghr-0.10.4-linux-musl-arm64.tar.gz.minisig", .browser_download_url = "" },
        .{ .name = "ghr-0.10.4-linux-musl-arm64.tar.gz.sigstore.json", .browser_download_url = "" },
        .{ .name = "ghr-0.10.4-linux-x64.tar.gz", .browser_download_url = "" },
        .{ .name = "ghr-0.10.4-linux-musl-x64.tar.gz", .browser_download_url = "" },
    };
    const aarch64_arch: []const []const u8 = &.{ "aarch64", "arm64" };
    const gnu_best = try findBestAssetForKeywords(&assets, .{
        .os = &.{"linux"},
        .arch = aarch64_arch,
        .libc = .gnu,
    });
    try std.testing.expectEqualStrings("ghr-0.10.4-linux-arm64.tar.gz", gnu_best.name);

    const musl_best = try findBestAssetForKeywords(&assets, .{
        .os = &.{"linux"},
        .arch = aarch64_arch,
        .libc = .musl,
    });
    try std.testing.expectEqualStrings("ghr-0.10.4-linux-musl-arm64.tar.gz", musl_best.name);
}

test "findBestAsset selects x86_64-unknown-linux-musl for BurntSushi/ripgrep when foreign-arch -gnu tarballs exist (issue #264)" {
    // BurntSushi/ripgrep publishes x86_64 Linux ONLY as `-musl`, alongside
    // `-gnu` tarballs for aarch64, i686, powerpc64, s390x, and armv7 plus an
    // amd64 `.deb`. On x86_64 glibc hosts, foreign-arch `-gnu` tarballs must
    // be rejected by `isForeignArch` and the portable `x86_64-unknown-linux-musl`
    // tarball must win over both foreign-arch `-gnu` and `.deb`.
    const rg_assets = [_]Asset{
        .{ .name = "ripgrep-14.1.0-aarch64-apple-darwin.tar.gz", .browser_download_url = "" },
        .{ .name = "ripgrep-14.1.0-aarch64-unknown-linux-gnu.tar.gz", .browser_download_url = "" },
        .{ .name = "ripgrep-14.1.0-armv7-unknown-linux-gnueabihf.tar.gz", .browser_download_url = "" },
        .{ .name = "ripgrep-14.1.0-armv7-unknown-linux-musleabihf.tar.gz", .browser_download_url = "" },
        .{ .name = "ripgrep-14.1.0-i686-unknown-linux-gnu.tar.gz", .browser_download_url = "" },
        .{ .name = "ripgrep-14.1.0-powerpc64-unknown-linux-gnu.tar.gz", .browser_download_url = "" },
        .{ .name = "ripgrep-14.1.0-s390x-unknown-linux-gnu.tar.gz", .browser_download_url = "" },
        .{ .name = "ripgrep-14.1.0-x86_64-apple-darwin.tar.gz", .browser_download_url = "" },
        .{ .name = "ripgrep-14.1.0-x86_64-pc-windows-msvc.zip", .browser_download_url = "" },
        .{ .name = "ripgrep-14.1.0-x86_64-unknown-linux-musl.tar.gz", .browser_download_url = "" },
        .{ .name = "ripgrep_14.1.0-1_amd64.deb", .browser_download_url = "" },
    };
    const x86_64_arch: []const []const u8 = &.{ "x86_64", "x64", "amd64" };
    const aarch64_arch: []const []const u8 = &.{ "aarch64", "arm64" };

    try std.testing.expect(isForeignArch("ripgrep-14.1.0-powerpc64-unknown-linux-gnu.tar.gz", x86_64_arch));
    try std.testing.expect(isForeignArch("ripgrep-14.1.0-s390x-unknown-linux-gnu.tar.gz", x86_64_arch));
    try std.testing.expect(isForeignArch("fd-v10.2.0-arm-unknown-linux-gnueabihf.tar.gz", aarch64_arch));
    try std.testing.expect(isForeignArch("go1.23.0.linux-arm.tar.gz", aarch64_arch));
    try std.testing.expect(!isForeignArch("tool-linux-arm64.tar.gz", aarch64_arch));

    const rg_x64_gnu = try findBestAssetForKeywords(&rg_assets, .{
        .os = &.{"linux"},
        .arch = x86_64_arch,
        .libc = .gnu,
    });
    try std.testing.expectEqualStrings("ripgrep-14.1.0-x86_64-unknown-linux-musl.tar.gz", rg_x64_gnu.name);

    const rg_arm_gnu = try findBestAssetForKeywords(&rg_assets, .{
        .os = &.{"linux"},
        .arch = aarch64_arch,
        .libc = .gnu,
    });
    try std.testing.expectEqualStrings("ripgrep-14.1.0-aarch64-unknown-linux-gnu.tar.gz", rg_arm_gnu.name);
}

test "needsLibcDisambiguation skips single-option and uniform-libc releases (issue #264)" {
    const linux_os: []const []const u8 = &.{"linux"};
    const aarch64_arch: []const []const u8 = &.{ "aarch64", "arm64" };

    // Single Linux+arch candidate: no disambiguation needed.
    const single = [_]Asset{
        .{ .name = "tool-aarch64-unknown-linux-musl.tar.gz", .browser_download_url = "" },
        .{ .name = "tool-x86_64-unknown-linux-gnu.tar.gz", .browser_download_url = "" },
        .{ .name = "tool-aarch64-apple-darwin.tar.gz", .browser_download_url = "" },
    };
    try std.testing.expect(!needsLibcDisambiguation(&single, linux_os, aarch64_arch));

    // Multiple Linux+arch candidates, all unmarked: no disambiguation needed.
    const unmarked_multi = [_]Asset{
        .{ .name = "wasmtime-v44.0.0-aarch64-linux.tar.xz", .browser_download_url = "" },
        .{ .name = "wasmtime-v44.0.0-aarch64-linux-c-api.tar.xz", .browser_download_url = "" },
    };
    try std.testing.expect(!needsLibcDisambiguation(&unmarked_multi, linux_os, aarch64_arch));

    // Multiple Linux+arch candidates, all musl: no disambiguation needed.
    const musl_only_multi = [_]Asset{
        .{ .name = "tool-aarch64-unknown-linux-musl.tar.gz", .browser_download_url = "" },
        .{ .name = "tool-aarch64-unknown-linux-musl-debug.tar.gz", .browser_download_url = "" },
    };
    try std.testing.expect(!needsLibcDisambiguation(&musl_only_multi, linux_os, aarch64_arch));

    // Unmarked + -musl: disambiguation needed.
    const bun_like = [_]Asset{
        .{ .name = "bun-linux-aarch64.zip", .browser_download_url = "" },
        .{ .name = "bun-linux-aarch64-musl.zip", .browser_download_url = "" },
    };
    try std.testing.expect(needsLibcDisambiguation(&bun_like, linux_os, aarch64_arch));
}

test "resolveLinuxHostLibc and parseElfPtInterp cover loader and ELF cases (issue #264)" {
    // Only glibc loader -> .gnu; only musl loader -> .musl.
    try std.testing.expectEqual(Libc.gnu, resolveLinuxHostLibc(.{ .has_glibc_loader = true }));
    try std.testing.expectEqual(Libc.musl, resolveLinuxHostLibc(.{ .has_musl_loader = true }));
    // Alpine gcompat/musl symlinks are rejected as native glibc loaders.
    try std.testing.expect(isGlibcCompatShimTarget("/lib/ld-musl-aarch64.so.1"));
    try std.testing.expect(isGlibcCompatShimTarget("/lib/libgcompat.so.0"));
    try std.testing.expect(!isGlibcCompatShimTarget("aarch64-linux-gnu/ld-linux-aarch64.so.1"));
    // Both loaders present -> ELF PT_INTERP wins, falling back to /etc/alpine-release.
    try std.testing.expectEqual(Libc.gnu, resolveLinuxHostLibc(.{
        .has_glibc_loader = true,
        .has_musl_loader = true,
        .userland_interp_libc = .gnu,
    }));
    try std.testing.expectEqual(Libc.musl, resolveLinuxHostLibc(.{
        .has_glibc_loader = true,
        .has_musl_loader = true,
        .userland_interp_libc = .musl,
    }));
    try std.testing.expectEqual(Libc.musl, resolveLinuxHostLibc(.{
        .has_glibc_loader = true,
        .has_musl_loader = true,
        .has_alpine_release = true,
    }));
    // Scratch / distroless/static (neither loader on known arch) -> .musl.
    try std.testing.expectEqual(Libc.musl, resolveLinuxHostLibc(.{
        .has_standard_loader_table = true,
        .has_glibc_loader = false,
        .has_musl_loader = false,
    }));

    // Construct a minimal valid 64-bit little-endian ELF with PT_INTERP.
    var elf64: [160]u8 = @splat(0);
    @memcpy(elf64[0..4], "\x7fELF");
    elf64[4] = 2; // EI_CLASS = ELFCLASS64
    elf64[5] = 1; // EI_DATA = ELFDATA2LSB
    std.mem.writeInt(u64, elf64[32..40], 64, .little); // e_phoff
    std.mem.writeInt(u16, elf64[54..56], 56, .little); // e_phentsize
    std.mem.writeInt(u16, elf64[56..58], 1, .little); // e_phnum
    std.mem.writeInt(u32, elf64[64..68], 3, .little); // p_type = PT_INTERP
    const interp_str = "/lib/ld-linux-aarch64.so.1\x00";
    std.mem.writeInt(u64, elf64[72..80], 120, .little); // p_offset
    std.mem.writeInt(u64, elf64[96..104], interp_str.len, .little); // p_filesz
    @memcpy(elf64[120 .. 120 + interp_str.len], interp_str);
    const parsed64 = parseElfPtInterp(&elf64) orelse return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings("/lib/ld-linux-aarch64.so.1", parsed64);
    try std.testing.expectEqual(Libc.gnu, classifyInterpreterLibc(parsed64).?);
    try std.testing.expectEqual(Libc.musl, classifyInterpreterLibc("/lib/ld-musl-x86_64.so.1").?);

    // Static ELF with PT_LOAD (1) only -> null.
    std.mem.writeInt(u32, elf64[64..68], 1, .little);
    try std.testing.expect(parseElfPtInterp(&elf64) == null);

    // Minimal valid 32-bit big-endian ELF with PT_INTERP.
    var elf32: [128]u8 = @splat(0);
    @memcpy(elf32[0..4], "\x7fELF");
    elf32[4] = 1; // EI_CLASS = ELFCLASS32
    elf32[5] = 2; // EI_DATA = ELFDATA2MSB
    std.mem.writeInt(u32, elf32[28..32], 52, .big); // e_phoff
    std.mem.writeInt(u16, elf32[42..44], 32, .big); // e_phentsize
    std.mem.writeInt(u16, elf32[44..46], 1, .big); // e_phnum
    std.mem.writeInt(u32, elf32[52..56], 3, .big); // p_type = PT_INTERP
    const musl32_interp = "/lib/ld-musl-i386.so.1\x00";
    std.mem.writeInt(u32, elf32[56..60], 88, .big); // p_offset
    std.mem.writeInt(u32, elf32[68..72], musl32_interp.len, .big); // p_filesz
    @memcpy(elf32[88 .. 88 + musl32_interp.len], musl32_interp);
    const parsed32 = parseElfPtInterp(&elf32) orelse return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings("/lib/ld-musl-i386.so.1", parsed32);
    try std.testing.expectEqual(Libc.musl, classifyInterpreterLibc(parsed32).?);

    // Truncated / non-ELF -> null.
    try std.testing.expect(parseElfPtInterp("not an elf") == null);
}

test "findBestAsset picks gnu on glibc host and musl on musl host (issue #116)" {
    const assets = [_]Asset{
        .{ .name = "rustup-1.29.0-x86_64-unknown-linux-gnu.tar.gz", .browser_download_url = "" },
        .{ .name = "rustup-1.29.0-x86_64-unknown-linux-musl.tar.gz", .browser_download_url = "" },
    };
    const x86_64_arch: []const []const u8 = &.{ "x86_64", "x64", "amd64" };
    const gnu_best = try findBestAssetForKeywords(&assets, .{
        .os = &.{"linux"},
        .arch = x86_64_arch,
        .libc = .gnu,
    });
    try std.testing.expectEqualStrings("rustup-1.29.0-x86_64-unknown-linux-gnu.tar.gz", gnu_best.name);
    const musl_best = try findBestAssetForKeywords(&assets, .{
        .os = &.{"linux"},
        .arch = x86_64_arch,
        .libc = .musl,
    });
    try std.testing.expectEqualStrings("rustup-1.29.0-x86_64-unknown-linux-musl.tar.gz", musl_best.name);
}

test "musl-only release still installs on a glibc host (issue #116)" {
    const assets = [_]Asset{
        .{ .name = "tool-x86_64-unknown-linux-musl.tar.gz", .browser_download_url = "" },
    };
    const best = try findBestAssetForKeywords(&assets, .{
        .os = &.{"linux"},
        .arch = &.{ "x86_64", "x64", "amd64" },
        .libc = .gnu,
    });
    try std.testing.expectEqualStrings("tool-x86_64-unknown-linux-musl.tar.gz", best.name);
}

test "findBestAsset errors on aarch64 when only amd64 Linux assets exist (issue #55 lunatic)" {
    const assets = [_]Asset{
        .{ .name = "lunatic-linux-amd64.tar.gz", .browser_download_url = "" },
        .{ .name = "lunatic-macos-universal.tar.gz", .browser_download_url = "" },
        .{ .name = "lunatic-windows-amd64.zip", .browser_download_url = "" },
    };
    const result = findBestAssetForKeywords(&assets, .{
        .os = &.{"linux"},
        .arch = &.{ "aarch64", "arm64" },
    });
    try std.testing.expectError(error.NoMatchingAsset, result);
}

test "findBestAsset errors on aarch64 when only x64 Linux assets exist (issue #55 WAVM)" {
    const assets = [_]Asset{
        .{ .name = "wavm-nightly-2026-04-05-linux-x64.tar.gz", .browser_download_url = "" },
        .{ .name = "wavm-nightly-2026-04-05-macos-arm64.tar.gz", .browser_download_url = "" },
        .{ .name = "wavm-nightly-2026-04-05-macos-x64.tar.gz", .browser_download_url = "" },
        .{ .name = "wavm-nightly-2026-04-05-windows-arm64.zip", .browser_download_url = "" },
        .{ .name = "wavm-nightly-2026-04-05-windows-x64.zip", .browser_download_url = "" },
    };
    const result = findBestAssetForKeywords(&assets, .{
        .os = &.{"linux"},
        .arch = &.{ "aarch64", "arm64" },
    });
    try std.testing.expectError(error.NoMatchingAsset, result);
}

test "findBestAsset errors on x86_64 when only aarch64 Linux assets exist" {
    const assets = [_]Asset{
        .{ .name = "tool-aarch64-linux.tar.gz", .browser_download_url = "" },
        .{ .name = "tool-aarch64-apple-darwin.tar.gz", .browser_download_url = "" },
        .{ .name = "tool-aarch64-windows.zip", .browser_download_url = "" },
    };
    const result = findBestAssetForKeywords(&assets, .{
        .os = &.{"linux"},
        .arch = &.{ "x86_64", "x64", "amd64" },
    });
    try std.testing.expectError(error.NoMatchingAsset, result);
}

test "findBestAsset selects host-arch Linux asset when both arches present" {
    const assets = [_]Asset{
        .{ .name = "tool-x86_64-linux.tar.gz", .browser_download_url = "" },
        .{ .name = "tool-aarch64-linux.tar.gz", .browser_download_url = "" },
    };
    const best = try findBestAssetForKeywords(&assets, .{
        .os = &.{"linux"},
        .arch = &.{ "aarch64", "arm64" },
    });
    try std.testing.expectEqualStrings("tool-aarch64-linux.tar.gz", best.name);
}

test "findBestAsset selects .deb on Linux arm64 when no tarball exists" {
    const assets = [_]Asset{
        .{ .name = "azureauth-0.9.6-win-arm64.zip", .browser_download_url = "" },
        .{ .name = "azureauth-0.9.6-osx-arm64.tar.gz", .browser_download_url = "" },
        .{ .name = "azureauth-0.9.6-linux-arm64.deb", .browser_download_url = "" },
    };
    const best = try findBestAssetForKeywords(&assets, .{
        .os = &.{"linux"},
        .arch = &.{ "aarch64", "arm64" },
    });
    try std.testing.expectEqualStrings("azureauth-0.9.6-linux-arm64.deb", best.name);
}

test "findBestAsset selects cosign bare binary for Linux" {
    const assets = [_]Asset{
        .{ .name = "cosign-darwin-amd64", .browser_download_url = "" },
        .{ .name = "cosign-linux-amd64", .browser_download_url = "" },
        .{ .name = "cosign-linux-amd64.sigstore.json", .browser_download_url = "" },
        .{ .name = "cosign-windows-amd64.exe", .browser_download_url = "" },
        .{ .name = "cosign_checksums.txt", .browser_download_url = "" },
    };
    const best = try findBestAssetForKeywords(&assets, .{
        .os = &.{"linux"},
        .arch = &.{ "x86_64", "x64", "amd64" },
    });
    try std.testing.expectEqualStrings("cosign-linux-amd64", best.name);
}

test "release JSON carries the numeric asset id used for durable provenance" {
    const allocator = std.testing.allocator;
    const json_body =
        \\{"tag_name":"v1.0.0","assets":[{"id":220886623,"name":"app.tar.gz","browser_download_url":"https://example.com/app.tar.gz","url":"https://api.github.com/repos/o/r/releases/assets/220886623","digest":"sha256:abc"}]}
    ;
    const parsed = try std.json.parseFromSlice(Release, allocator, json_body, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    const asset = parsed.value.assets[0];
    try std.testing.expectEqual(@as(i64, 220886623), asset.id.?);
    try std.testing.expectEqualStrings("sha256:abc", asset.digest.?);
}

test "an asset without an id parses with a null id" {
    const allocator = std.testing.allocator;
    const json_body =
        \\{"tag_name":"v1.0.0","assets":[{"name":"app.tar.gz","browser_download_url":"https://example.com/app.tar.gz"}]}
    ;
    const parsed = try std.json.parseFromSlice(Release, allocator, json_body, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    try std.testing.expect(parsed.value.assets[0].id == null);
}

test "ParsedRelease deinit frees all memory" {
    const allocator = std.testing.allocator;

    const json_body = try allocator.dupe(u8,
        \\{"tag_name":"v1.0.0","assets":[{"name":"app.tar.gz","browser_download_url":"https://example.com/app.tar.gz"}]}
    );

    const parsed = try std.json.parseFromSlice(Release, allocator, json_body, .{ .ignore_unknown_fields = true });

    var pr: ParsedRelease = .{ .parsed = parsed, .body = json_body, .allocator = allocator };

    try std.testing.expectEqualStrings("v1.0.0", pr.parsed.value.tag_name);
    try std.testing.expectEqual(@as(usize, 1), pr.parsed.value.assets.len);
    try std.testing.expectEqualStrings("app.tar.gz", pr.parsed.value.assets[0].name);

    pr.deinit();
}

test "urlEncode handles special characters" {
    const allocator = std.testing.allocator;

    const plain = try urlEncode(allocator, "v1.0.0");
    defer allocator.free(plain);
    try std.testing.expectEqualStrings("v1.0.0", plain);

    const plus = try urlEncode(allocator, "v1.0.0+build");
    defer allocator.free(plus);
    try std.testing.expectEqualStrings("v1.0.0%2Bbuild", plus);

    const space = try urlEncode(allocator, "my tag");
    defer allocator.free(space);
    try std.testing.expectEqualStrings("my%20tag", space);

    const multi = try urlEncode(allocator, "a+b&c#d");
    defer allocator.free(multi);
    try std.testing.expectEqualStrings("a%2Bb%26c%23d", multi);

    const percent = try urlEncode(allocator, "100%done");
    defer allocator.free(percent);
    try std.testing.expectEqualStrings("100%25done", percent);
}

test "isHex64 accepts and rejects" {
    try std.testing.expect(isHex64("0123456789abcdefABCDEF000000000000000000000000000000000000000000"));
    try std.testing.expect(!isHex64("0123"));
    try std.testing.expect(!isHex64("zzzz" ++ @as([60]u8, @splat('0'))));
    try std.testing.expect(!isHex64("g" ++ @as([63]u8, @splat('0'))));
}

test "parseChecksumLine GNU two-space form" {
    const line = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789  app.tar.gz";
    const e = parseChecksumLine(line) orelse return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789", e.hex);
    try std.testing.expectEqualStrings("app.tar.gz", e.name);
    try std.testing.expectEqual(ChecksumAlgo.sha256, e.algo);
}

test "parseChecksumLine GNU binary-mode asterisk" {
    const line = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff *bin.exe";
    const e = parseChecksumLine(line) orelse return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings("bin.exe", e.name);
    try std.testing.expectEqual(ChecksumAlgo.sha256, e.algo);
}

test "parseChecksumLine strips leading ./" {
    const line = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff  ./foo";
    const e = parseChecksumLine(line) orelse return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings("foo", e.name);
}

test "parseChecksumLine BSD form" {
    const line = "SHA256 (app.tar.gz) = abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    const e = parseChecksumLine(line) orelse return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings("app.tar.gz", e.name);
    try std.testing.expectEqualStrings("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789", e.hex);
    try std.testing.expectEqual(ChecksumAlgo.sha256, e.algo);
}

test "parseChecksumLine GNU sha512 two-space form" {
    // Real width Caddy publishes in `caddy_<ver>_checksums.txt`: 128-hex
    // SHA-512, not SHA-256, despite the generic "checksums.txt" filename.
    const pairs: [64][2]u8 = @splat(.{ 'a', 'b' });
    const hex: *const [128]u8 = @ptrCast(&pairs);
    const line = hex.* ++ "  caddy_2.11.4_linux_arm64.tar.gz";
    const e = parseChecksumLine(line) orelse return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings(hex, e.hex);
    try std.testing.expectEqualStrings("caddy_2.11.4_linux_arm64.tar.gz", e.name);
    try std.testing.expectEqual(ChecksumAlgo.sha512, e.algo);
}

test "parseChecksumLine BSD sha512 form" {
    const pairs: [64][2]u8 = @splat(.{ 'c', 'd' });
    const hex: *const [128]u8 = @ptrCast(&pairs);
    const line = "SHA512 (app.tar.gz) = " ++ hex.*;
    const e = parseChecksumLine(line) orelse return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings("app.tar.gz", e.name);
    try std.testing.expectEqualStrings(hex, e.hex);
    try std.testing.expectEqual(ChecksumAlgo.sha512, e.algo);
}

test "parseChecksumLine skips comments and blanks" {
    try std.testing.expect(parseChecksumLine("") == null);
    try std.testing.expect(parseChecksumLine("   \r\n") == null);
    try std.testing.expect(parseChecksumLine("# header line") == null);
    try std.testing.expect(parseChecksumLine("not a real line") == null);
    try std.testing.expect(parseChecksumLine("dead  short") == null);
}

test "lookupChecksum finds entry across formats" {
    const body =
        "# generated by something\n" ++
        "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef  other.bin\n" ++
        "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789  app.tar.gz\n" ++
        "SHA256 (alt.zip) = 1111111111111111111111111111111111111111111111111111111111111111\n";
    const got = lookupChecksum(body, "app.tar.gz") orelse return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789", got.hex);
    try std.testing.expectEqual(ChecksumAlgo.sha256, got.algo);
    const got2 = lookupChecksum(body, "alt.zip") orelse return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings("1111111111111111111111111111111111111111111111111111111111111111", got2.hex);
    try std.testing.expect(lookupChecksum(body, "missing") == null);
}

test "lookupChecksum resolves sha512 entries in a caddy-shaped checksums.txt" {
    // Trimmed shape of the real caddy_2.11.4_checksums.txt (128-hex SHA-512
    // entries, no algorithm hint in the aggregate filename).
    const body =
        @as([128]u8, @splat('1')) ++ "  caddy_2.11.4_linux_amd64.tar.gz\n" ++
        @as([128]u8, @splat('2')) ++ "  caddy_2.11.4_linux_arm64.tar.gz\n" ++
        @as([128]u8, @splat('3')) ++ "  caddy_2.11.4_windows_amd64.zip\n";
    const got = lookupChecksum(body, "caddy_2.11.4_linux_arm64.tar.gz") orelse return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings(&@as([128]u8, @splat('2')), got.hex);
    try std.testing.expectEqual(ChecksumAlgo.sha512, got.algo);
    try std.testing.expect(lookupChecksum(body, "caddy_2.11.4_freebsd_amd64.tar.gz") == null);
}

test "lookupChecksum parses certutil format (Windows .sha256 sidecars)" {
    // Verbatim shape of `certutil -hashfile <name> SHA256` output, which
    // BurntSushi/ripgrep publishes as its Windows `.sha256` sidecars (CRLF
    // line endings, three lines: header, bare digest, trailing status).
    const body =
        "SHA256 hash of ripgrep-14.1.1-x86_64-pc-windows-gnu.zip:\r\n" ++
        "01469c43c3fffdb4baff80469a75a7bf1dc3d0bf4ef63cda72a22f885f27465a\r\n" ++
        "CertUtil: -hashfile command completed successfully.\r\n";
    const got = lookupChecksum(body, "ripgrep-14.1.1-x86_64-pc-windows-gnu.zip") orelse
        return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings(
        "01469c43c3fffdb4baff80469a75a7bf1dc3d0bf4ef63cda72a22f885f27465a",
        got.hex,
    );
    try std.testing.expect(lookupChecksum(body, "wrong-name.zip") == null);
}

test "lookupChecksum mixes certutil and gnu entries in one file" {
    const body =
        "SHA256 hash of asset-a.zip:\r\n" ++
        @as([64]u8, @splat('a')) ++ "\r\n" ++
        "CertUtil: -hashfile command completed successfully.\r\n" ++
        @as([64]u8, @splat('b')) ++ "  asset-b.zip\n";
    const a = lookupChecksum(body, "asset-a.zip") orelse return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings(&@as([64]u8, @splat('a')), a.hex);
    const b = lookupChecksum(body, "asset-b.zip") orelse return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings(&@as([64]u8, @splat('b')), b.hex);
}

test "checksumNameMatches strips path and ignores case" {
    try std.testing.expect(checksumNameMatches("./Foo.TGZ", "foo.tgz"));
    try std.testing.expect(checksumNameMatches("dist/foo.tgz", "foo.tgz"));
    try std.testing.expect(!checksumNameMatches("bar.tgz", "foo.tgz"));
}

test "isChecksumFile accepts sha256 and sha512 forms, rejects sigs and md5" {
    try std.testing.expect(isChecksumFile("app.tar.gz.sha256"));
    try std.testing.expect(isChecksumFile("checksums.txt"));
    try std.testing.expect(isChecksumFile("SHA256SUMS"));
    try std.testing.expect(isChecksumFile("SHASUMS256.txt"));
    try std.testing.expect(isChecksumFile("SHASUMS512.txt"));
    try std.testing.expect(isChecksumFile("project_checksums_v1.0.txt"));
    try std.testing.expect(isChecksumFile("app.tar.gz.sha512"));
    try std.testing.expect(isChecksumFile("SHA512SUMS"));
    try std.testing.expect(!isChecksumFile("app.tar.gz"));
    try std.testing.expect(!isChecksumFile("app.tar.gz.sig"));
    try std.testing.expect(!isChecksumFile("app.tar.gz.md5"));
    try std.testing.expect(!isChecksumFile("checksums.txt.sig"));
    try std.testing.expect(!isChecksumFile("SHASUMS256.txt.asc"));
    try std.testing.expect(!isChecksumFile("SHASUMS.txt"));
    try std.testing.expect(!isChecksumFile("release.pub"));
    try std.testing.expect(!isInstallableAsset("SHA256SUMS"));
    try std.testing.expect(!isInstallableAsset("SHASUMS256"));
}

test "findChecksumAsset prefers sidecar over aggregate" {
    const assets = [_]Asset{
        .{ .name = "app-linux.tar.gz", .browser_download_url = "" },
        .{ .name = "checksums.txt", .browser_download_url = "" },
        .{ .name = "app-linux.tar.gz.sha256", .browser_download_url = "" },
    };
    const got = findChecksumAsset(&assets, "app-linux.tar.gz") orelse return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings("app-linux.tar.gz.sha256", got.name);
}

test "findChecksumAsset falls back to aggregate" {
    const assets = [_]Asset{
        .{ .name = "app-linux.tar.gz", .browser_download_url = "" },
        .{ .name = "SHA256SUMS", .browser_download_url = "" },
    };
    const got = findChecksumAsset(&assets, "app-linux.tar.gz") orelse return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings("SHA256SUMS", got.name);
}

test "findChecksumAsset prefers sha256 sidecar over sha512 sidecar" {
    const assets = [_]Asset{
        .{ .name = "app-linux.tar.gz", .browser_download_url = "" },
        .{ .name = "app-linux.tar.gz.sha512", .browser_download_url = "" },
        .{ .name = "app-linux.tar.gz.sha256", .browser_download_url = "" },
    };
    const got = findChecksumAsset(&assets, "app-linux.tar.gz") orelse return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings("app-linux.tar.gz.sha256", got.name);
}

test "findChecksumAsset finds a sha512-only sidecar" {
    const assets = [_]Asset{
        .{ .name = "app-linux.tar.gz", .browser_download_url = "" },
        .{ .name = "app-linux.tar.gz.sha512", .browser_download_url = "" },
        .{ .name = "release.sig", .browser_download_url = "" },
    };
    const got = findChecksumAsset(&assets, "app-linux.tar.gz") orelse return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings("app-linux.tar.gz.sha512", got.name);
}

test "findChecksumAsset matches archive-stem sidecar and ignores sibling sidecars" {
    // Shape of zellij-org/zellij and reubeno/brush releases: per-target
    // `.sha256sum` / `.sha256` files named `<stem>.sha256[sum]` (replacing
    // `.tar.gz` / `.zip` rather than appending to it).
    const zellij_assets = [_]Asset{
        .{ .name = "zellij-aarch64-apple-darwin.sha256sum", .browser_download_url = "" },
        .{ .name = "zellij-aarch64-apple-darwin.tar.gz", .browser_download_url = "" },
        .{ .name = "zellij-aarch64-unknown-linux-musl.sha256sum", .browser_download_url = "" },
        .{ .name = "zellij-aarch64-unknown-linux-musl.tar.gz", .browser_download_url = "" },
        .{ .name = "zellij-x86_64-pc-windows-msvc.sha256sum", .browser_download_url = "" },
        .{ .name = "zellij-x86_64-pc-windows-msvc.zip", .browser_download_url = "" },
    };
    const got_linux = findChecksumAsset(&zellij_assets, "zellij-aarch64-unknown-linux-musl.tar.gz") orelse
        return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings("zellij-aarch64-unknown-linux-musl.sha256sum", got_linux.name);

    const got_win = findChecksumAsset(&zellij_assets, "zellij-x86_64-pc-windows-msvc.zip") orelse
        return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings("zellij-x86_64-pc-windows-msvc.sha256sum", got_win.name);

    // When a sibling asset has no sidecar and there is no aggregate checksum
    // file, another platform's sidecar must never be borrowed as an aggregate.
    const partial_assets = [_]Asset{
        .{ .name = "app-aarch64-apple-darwin.tar.gz.sha256", .browser_download_url = "" },
        .{ .name = "app-aarch64-apple-darwin.tar.gz", .browser_download_url = "" },
        .{ .name = "app-x86_64-unknown-linux-gnu.tar.gz", .browser_download_url = "" },
    };
    try std.testing.expect(findChecksumAsset(&partial_assets, "app-x86_64-unknown-linux-gnu.tar.gz") == null);
}

pub fn writeSingleEntryStoredZip(
    allocator: std.mem.Allocator,
    entry_name: []const u8,
    payload: []const u8,
) ![]u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);

    const crc = std.hash.Crc32.hash(payload);
    const name_len: u16 = @intCast(entry_name.len);
    const data_len: u32 = @intCast(payload.len);

    // Local file header (30 bytes)
    try out.appendSlice(allocator, "PK\x03\x04");
    try out.appendSlice(allocator, &std.mem.toBytes(@as(u16, 20))); // version needed
    try out.appendSlice(allocator, &std.mem.toBytes(@as(u16, 0))); // flags
    try out.appendSlice(allocator, &std.mem.toBytes(@as(u16, 0))); // compression = store
    try out.appendSlice(allocator, &std.mem.toBytes(@as(u16, 0))); // mod time
    try out.appendSlice(allocator, &std.mem.toBytes(@as(u16, 0))); // mod date
    try out.appendSlice(allocator, &std.mem.toBytes(crc));
    try out.appendSlice(allocator, &std.mem.toBytes(data_len));
    try out.appendSlice(allocator, &std.mem.toBytes(data_len));
    try out.appendSlice(allocator, &std.mem.toBytes(name_len));
    try out.appendSlice(allocator, &std.mem.toBytes(@as(u16, 0))); // extra len
    try out.appendSlice(allocator, entry_name);
    try out.appendSlice(allocator, payload);

    const cd_offset: u32 = @intCast(out.items.len);
    // Central directory header (46 bytes)
    try out.appendSlice(allocator, "PK\x01\x02");
    try out.appendSlice(allocator, &std.mem.toBytes(@as(u16, 20))); // version made by
    try out.appendSlice(allocator, &std.mem.toBytes(@as(u16, 20))); // version needed
    try out.appendSlice(allocator, &std.mem.toBytes(@as(u16, 0))); // flags
    try out.appendSlice(allocator, &std.mem.toBytes(@as(u16, 0))); // compression = store
    try out.appendSlice(allocator, &std.mem.toBytes(@as(u16, 0))); // mod time
    try out.appendSlice(allocator, &std.mem.toBytes(@as(u16, 0))); // mod date
    try out.appendSlice(allocator, &std.mem.toBytes(crc));
    try out.appendSlice(allocator, &std.mem.toBytes(data_len));
    try out.appendSlice(allocator, &std.mem.toBytes(data_len));
    try out.appendSlice(allocator, &std.mem.toBytes(name_len));
    try out.appendSlice(allocator, &std.mem.toBytes(@as(u16, 0))); // extra len
    try out.appendSlice(allocator, &std.mem.toBytes(@as(u16, 0))); // comment len
    try out.appendSlice(allocator, &std.mem.toBytes(@as(u16, 0))); // disk number
    try out.appendSlice(allocator, &std.mem.toBytes(@as(u16, 0))); // internal attrs
    try out.appendSlice(allocator, &std.mem.toBytes(@as(u32, 0))); // external attrs
    try out.appendSlice(allocator, &std.mem.toBytes(@as(u32, 0))); // local header offset
    try out.appendSlice(allocator, entry_name);

    const cd_size: u32 = @intCast(out.items.len - cd_offset);
    // End of central directory record (22 bytes)
    try out.appendSlice(allocator, "PK\x05\x06");
    try out.appendSlice(allocator, &std.mem.toBytes(@as(u16, 0))); // disk number
    try out.appendSlice(allocator, &std.mem.toBytes(@as(u16, 0))); // cd start disk
    try out.appendSlice(allocator, &std.mem.toBytes(@as(u16, 1))); // entries on disk
    try out.appendSlice(allocator, &std.mem.toBytes(@as(u16, 1))); // total entries
    try out.appendSlice(allocator, &std.mem.toBytes(cd_size));
    try out.appendSlice(allocator, &std.mem.toBytes(cd_offset));
    try out.appendSlice(allocator, &std.mem.toBytes(@as(u16, 0))); // comment len

    return out.toOwnedSlice(allocator);
}

test "verifyArchiveMemberChecksums verifies zellij-shaped inner binary checksum" {
    const allocator = std.testing.allocator;
    const tio = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const binary_payload = "zellij-synthetic-binary-payload\n";
    var expected_digest: [32]u8 = undefined;
    Sha256.hash(binary_payload, &expected_digest, .{});
    var expected_hex: [64]u8 = undefined;
    sha256ToHex(expected_digest, &expected_hex);

    const asset_name = "zellij-aarch64-unknown-linux-musl.zip";
    const checksum_name = "zellij-aarch64-unknown-linux-musl.sha256sum";

    const zip_bytes = try writeSingleEntryStoredZip(allocator, "zellij", binary_payload);
    defer allocator.free(zip_bytes);

    var f = try tmp.dir.createFile(tio, asset_name, .{});
    try f.writeStreamingAll(tio, zip_bytes);
    f.close(tio);

    var cache_path_buf: [Dir.max_path_bytes]u8 = undefined;
    const cache_len = try tmp.dir.realPath(tio, &cache_path_buf);
    const cache_dir = cache_path_buf[0..cache_len];

    var archive_path_buf: [Dir.max_path_bytes]u8 = undefined;
    const archive_len = try tmp.dir.realPathFile(tio, asset_name, &archive_path_buf);
    const archive_path = archive_path_buf[0..archive_len];

    const checksum_line = try allocator.print(
        "{s}  target/aarch64-unknown-linux-musl/release/zellij\n",
        .{expected_hex},
    );
    defer allocator.free(checksum_line);

    var out_buf: [1024]u8 = undefined;
    var err_buf: [1024]u8 = undefined;
    var out_w: Writer = .fixed(&out_buf);
    var err_w: Writer = .fixed(&err_buf);

    const outcome = (try verifyArchiveMemberChecksums(
        allocator,
        tio,
        cache_dir,
        checksum_name,
        asset_name,
        archive_path,
        checksum_line,
        &out_w,
        &err_w,
    )) orelse return error.TestUnexpectedNull;
    try std.testing.expectEqual(VerifyOutcome.sha256_verified, outcome);

    // Mismatched inner binary digest must fail with error.ChecksumMismatch.
    const bad_line = "0000000000000000000000000000000000000000000000000000000000000000  target/aarch64-unknown-linux-musl/release/zellij\n";
    var out_w2: Writer = .fixed(&out_buf);
    var err_w2: Writer = .fixed(&err_buf);
    try std.testing.expectError(
        error.ChecksumMismatch,
        verifyArchiveMemberChecksums(
            allocator,
            tio,
            cache_dir,
            checksum_name,
            asset_name,
            archive_path,
            bad_line,
            &out_w2,
            &err_w2,
        ),
    );
}

test "lookupAssetDigest extracts the GitHub sha256 digest" {
    const hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const assets = [_]Asset{
        .{ .name = "other.zip", .browser_download_url = "", .digest = "sha256:" ++ @as([64]u8, @splat('1')) },
        .{ .name = "app.tar.gz", .browser_download_url = "", .digest = "sha256:" ++ hex },
    };
    const got = lookupAssetDigest(&assets, "app.tar.gz") orelse return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings(hex, got);
    // Case-insensitive on the algorithm prefix.
    const upper = [_]Asset{
        .{ .name = "app.tar.gz", .browser_download_url = "", .digest = "SHA256:" ++ hex },
    };
    const got2 = lookupAssetDigest(&upper, "app.tar.gz") orelse return error.TestUnexpectedNull;
    try std.testing.expectEqualStrings(hex, got2);
}

test "lookupAssetDigest rejects missing, malformed, and non-sha256 digests" {
    const hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    // No digest (pre-2025-06-03 asset).
    const none = [_]Asset{.{ .name = "app.tar.gz", .browser_download_url = "" }};
    try std.testing.expect(lookupAssetDigest(&none, "app.tar.gz") == null);
    // Wrong algorithm.
    const sha512 = [_]Asset{.{ .name = "app.tar.gz", .browser_download_url = "", .digest = "sha512:" ++ hex }};
    try std.testing.expect(lookupAssetDigest(&sha512, "app.tar.gz") == null);
    // Truncated hex.
    const short = [_]Asset{.{ .name = "app.tar.gz", .browser_download_url = "", .digest = "sha256:dead" }};
    try std.testing.expect(lookupAssetDigest(&short, "app.tar.gz") == null);
    // No matching asset name.
    const ok = [_]Asset{.{ .name = "app.tar.gz", .browser_download_url = "", .digest = "sha256:" ++ hex }};
    try std.testing.expect(lookupAssetDigest(&ok, "missing.tar.gz") == null);
}

test "computeFileSha256 streams a synthetic file" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const payload = "the quick brown fox jumps over the lazy dog\n";
    var f = try tmp.dir.createFile(std.testing.io, "blob", .{});
    try f.writeStreamingAll(std.testing.io, payload);
    f.close(std.testing.io);

    var path_buf: [Dir.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPathFile(std.testing.io, "blob", &path_buf);
    const full_path = path_buf[0..n];

    const digest = try computeFileSha256(std.testing.io, full_path);
    var expected: [32]u8 = undefined;
    Sha256.hash(payload, &expected, .{});
    try std.testing.expectEqualSlices(u8, &expected, &digest);
}

test "computeFileSha512 streams a synthetic file" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const payload = "the quick brown fox jumps over the lazy dog\n";
    var f = try tmp.dir.createFile(std.testing.io, "blob", .{});
    try f.writeStreamingAll(std.testing.io, payload);
    f.close(std.testing.io);

    var path_buf: [Dir.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPathFile(std.testing.io, "blob", &path_buf);
    const full_path = path_buf[0..n];

    const digest = try computeFileSha512(std.testing.io, full_path);
    var expected: [64]u8 = undefined;
    Sha512.hash(payload, &expected, .{});
    try std.testing.expectEqualSlices(u8, &expected, &digest);
}

test "sha512ToHex formats a known digest" {
    var expected: [64]u8 = undefined;
    Sha512.hash("abc", &expected, .{});
    var hex: [128]u8 = undefined;
    sha512ToHex(expected, &hex);
    try std.testing.expectEqualStrings(
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" ++
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        &hex,
    );
}

test "hexEqIgnoreCase mixed case" {
    try std.testing.expect(hexEqIgnoreCase(
        "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789",
        "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
    ));
    try std.testing.expect(!hexEqIgnoreCase(
        "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456788",
    ));
}

test "findAssetByName exact match wins over ambiguous substring" {
    const a = std.testing.allocator;
    const assets = [_]Asset{
        .{ .name = "tool-linux-amd64.tar.gz", .browser_download_url = "" },
        .{ .name = "tool-linux-amd64", .browser_download_url = "" },
        .{ .name = "tool-windows-amd64.exe", .browser_download_url = "" },
    };
    switch (try findAssetByName(a, &assets, "tool-linux-amd64")) {
        .one => |asset| try std.testing.expectEqualStrings("tool-linux-amd64", asset.name),
        else => try std.testing.expect(false),
    }
}

test "findAssetByName unique substring match" {
    const a = std.testing.allocator;
    const assets = [_]Asset{
        .{ .name = "tool-linux-amd64.tar.gz", .browser_download_url = "" },
        .{ .name = "tool-windows-amd64.exe", .browser_download_url = "" },
    };
    switch (try findAssetByName(a, &assets, "LINUX")) {
        .one => |asset| try std.testing.expectEqualStrings("tool-linux-amd64.tar.gz", asset.name),
        else => try std.testing.expect(false),
    }
}

test "findAssetByName ambiguous substring returns candidates" {
    const a = std.testing.allocator;
    const assets = [_]Asset{
        .{ .name = "tool-linux-amd64.tar.gz", .browser_download_url = "" },
        .{ .name = "tool-linux-arm64.tar.gz", .browser_download_url = "" },
        .{ .name = "tool-windows-amd64.exe", .browser_download_url = "" },
    };
    switch (try findAssetByName(a, &assets, "linux")) {
        .ambiguous => |list| {
            defer a.free(list);
            try std.testing.expectEqual(@as(usize, 2), list.len);
        },
        else => try std.testing.expect(false),
    }
}

test "findAssetByName none when nothing matches" {
    const a = std.testing.allocator;
    const assets = [_]Asset{
        .{ .name = "tool-linux-amd64.tar.gz", .browser_download_url = "" },
    };
    try std.testing.expectEqual(AssetMatch.none, try findAssetByName(a, &assets, "macos"));
}

test "findAssetByName ignores sidecars so primary asset is unique" {
    const a = std.testing.allocator;
    const assets = [_]Asset{
        .{ .name = "petstore-test.wasm", .browser_download_url = "" },
        .{ .name = "petstore-test.wasm.ghr", .browser_download_url = "" },
        .{ .name = "petstore-test.wasm.minisig", .browser_download_url = "" },
        .{ .name = "petstore-test.wasm.sigstore.json", .browser_download_url = "" },
        .{ .name = "petstore-test.wasm.sha256", .browser_download_url = "" },
    };
    switch (try findAssetByName(a, &assets, "petstore-test")) {
        .one => |asset| try std.testing.expectEqualStrings("petstore-test.wasm", asset.name),
        else => try std.testing.expect(false),
    }
}

test "findAssetByName exact sidecar name still resolves" {
    const a = std.testing.allocator;
    const assets = [_]Asset{
        .{ .name = "petstore-test.wasm", .browser_download_url = "" },
        .{ .name = "petstore-test.wasm.ghr", .browser_download_url = "" },
    };
    switch (try findAssetByName(a, &assets, "petstore-test.wasm.ghr")) {
        .one => |asset| try std.testing.expectEqualStrings("petstore-test.wasm.ghr", asset.name),
        else => try std.testing.expect(false),
    }
}

/// The assets of wazig-dev/wazig v1.0.0-beta.1.
const wazig_assets = [_]Asset{
    .{ .name = "SHA256SUMS", .browser_download_url = "u" },
    .{ .name = "SOURCE.txt", .browser_download_url = "u" },
    .{ .name = "wazig.tar.zst", .browser_download_url = "u" },
    .{ .name = "wazig.tar.zst.ghr", .browser_download_url = "u" },
    .{ .name = "wazigc-aarch64-linux-1.0.0-beta.1.tar.zst", .browser_download_url = "u" },
    .{ .name = "wazigc-x86_64-linux-1.0.0-beta.1.tar.zst", .browser_download_url = "u" },
    .{ .name = "wazigl-aarch64-linux-1.0.0-beta.1.tar.zst", .browser_download_url = "u" },
    .{ .name = "wazigl-aarch64-macos-1.0.0-beta.1.tar.zst", .browser_download_url = "u" },
    .{ .name = "wazigl-x86_64-linux-1.0.0-beta.1.tar.zst", .browser_download_url = "u" },
    .{ .name = "wazigl-x86_64-macos-1.0.0-beta.1.tar.zst", .browser_download_url = "u" },
    .{ .name = "wazigl-x86_64-windows-1.0.0-beta.1.zip", .browser_download_url = "u" },
};

/// The assets of wazig-dev/wazig v1.0.0-beta.2.
const wazig_beta2_assets = [_]Asset{
    .{ .name = "SHA256SUMS", .browser_download_url = "u" },
    .{ .name = "SOURCE.txt", .browser_download_url = "u" },
    .{ .name = "wazig-aarch64-linux-1.0.0-beta.2.tar.zst", .browser_download_url = "u" },
    .{ .name = "wazig-aarch64-macos-1.0.0-beta.2.tar.zst", .browser_download_url = "u" },
    .{ .name = "wazig-aarch64-windows-1.0.0-beta.2.zip", .browser_download_url = "u" },
    .{ .name = "wazig-x86_64-linux-1.0.0-beta.2.tar.zst", .browser_download_url = "u" },
    .{ .name = "wazig-x86_64-macos-1.0.0-beta.2.tar.zst", .browser_download_url = "u" },
    .{ .name = "wazig-x86_64-windows-1.0.0-beta.2.zip", .browser_download_url = "u" },
    .{ .name = "wazigb-aarch64-linux-1.0.0-beta.2.tar.zst", .browser_download_url = "u" },
    .{ .name = "wazigb-x86_64-linux-1.0.0-beta.2.tar.zst", .browser_download_url = "u" },
    .{ .name = "wazigi.tar.zst", .browser_download_url = "u" },
    .{ .name = "wazigi.tar.zst.ghr", .browser_download_url = "u" },
};

const t_linux_x64: PlatformKeywords = .{ .os = &.{"linux"}, .arch = &.{ "x86_64", "x64", "amd64" }, .libc = .gnu };
const t_linux_arm64: PlatformKeywords = .{ .os = &.{"linux"}, .arch = &.{ "aarch64", "arm64", "aarch_64" }, .libc = .gnu };
const t_macos_arm64: PlatformKeywords = .{ .os = &.{ "macos", "darwin", "osx" }, .arch = &.{ "aarch64", "arm64" } };
const t_macos_x64: PlatformKeywords = .{ .os = t_macos_arm64.os, .arch = t_linux_x64.arch };
const t_windows_x64: PlatformKeywords = .{ .os = &.{ "windows", "win" }, .arch = &.{ "x86_64", "x64", "amd64" } };
const t_windows_arm64: PlatformKeywords = .{ .os = &.{ "windows", "win" }, .arch = &.{ "aarch64", "arm64" } };

/// A host without OS keywords, as `hostOsKeywords` gives for FreeBSD.
const t_freebsd_x64: PlatformKeywords = .{ .os = &.{}, .arch = t_linux_x64.arch };

/// `selectDefaultAssets` for `plat`.
fn tDefaultAssets(a: std.mem.Allocator, assets: []const Asset, repo: []const u8, plat: PlatformKeywords) !DefaultAssets {
    var pick_plat = plat;
    if (!needsLibcDisambiguation(assets, plat.os, plat.arch)) pick_plat.libc = null;
    const usual = try usualDefault(a, assets, repo, pick_plat);
    if (usual.isNamedAfter(repo)) return usual;
    return preferRepoBuild(a, assets, repo, usual, plat);
}

fn tExpectNames(want: []const []const u8, got: []const Asset) !void {
    try std.testing.expectEqual(want.len, got.len);
    for (want, got) |name, asset| try std.testing.expectEqualStrings(name, asset.name);
}

/// Name of the tool build selected for `name`, or null when there is none.
fn tSelectTool(assets: []const Asset, name: []const u8, plat: PlatformKeywords) !?[]const u8 {
    const selected = try selectAssetByNameForKeywords(std.testing.allocator, assets, name, plat);
    defer selected.deinit(std.testing.allocator);
    return switch (selected) {
        .tool => |a| a.name,
        .no_platform_build => null,
        else => error.TestUnexpectedResult,
    };
}

test "assetToolName cuts at the first platform or version token" {
    const cases = [_]struct { []const u8, []const u8 }{
        .{ "wazig.tar.zst", "wazig" },
        .{ "wazigc-x86_64-linux-1.0.0-beta.1.tar.zst", "wazigc" },
        .{ "wazigl-x86_64-windows-1.0.0-beta.1.zip", "wazigl" },
        .{ "petstore-test.wasm.zst", "petstore-test" },
        .{ "ripgrep-14.1.1-x86_64-unknown-linux-musl.tar.gz", "ripgrep" },
        .{ "bat-v0.24.0-i686-pc-windows-msvc.zip", "bat" },
        .{ "wasi-sdk-25.0-x86_64-linux.tar.gz", "wasi-sdk" },
        .{ "Tool_Linux_x86_64.tar.gz", "Tool" },
        .{ "my_tool_1.2.3_amd64.deb", "my_tool" },
        .{ "cosign-windows-amd64.exe", "cosign" },
        .{ "jq-macos14-arm64", "jq" },
        .{ "tool.linux-amd64.tar.gz", "tool" },
        .{ "bun-profile-linux-x64.zip", "bun-profile" },
        .{ "dockerc_x86-64-gnu", "dockerc" },
        // Words that merely begin like a platform or a version.
        .{ "docker-credential-osxkeychain-v0.8.2.darwin-arm64", "docker-credential-osxkeychain" },
        .{ "docker-credential-wincred-v0.8.2.windows-amd64.exe", "docker-credential-wincred" },
        .{ "op-1password-linux-x64.zip", "op-1password" },
        .{ "wazigl", "wazigl" },
    };
    for (cases) |case| try std.testing.expectEqualStrings(case[1], assetToolName(case[0]));
}

test "selectAssetByName picks a tool's build for the platform" {
    const cases = [_]struct { []const u8, PlatformKeywords, ?[]const u8 }{
        .{ "wazig", t_linux_x64, "wazig.tar.zst" },
        .{ "wazig", t_macos_arm64, "wazig.tar.zst" },
        .{ "wazig", t_windows_x64, "wazig.tar.zst" },
        .{ "wazigl", t_linux_x64, "wazigl-x86_64-linux-1.0.0-beta.1.tar.zst" },
        .{ "wazigl", t_linux_arm64, "wazigl-aarch64-linux-1.0.0-beta.1.tar.zst" },
        .{ "wazigl", t_macos_arm64, "wazigl-aarch64-macos-1.0.0-beta.1.tar.zst" },
        .{ "WaziGL", t_windows_x64, "wazigl-x86_64-windows-1.0.0-beta.1.zip" },
        .{ "wazigl", t_windows_arm64, null },
        .{ "wazigc", t_linux_x64, "wazigc-x86_64-linux-1.0.0-beta.1.tar.zst" },
        .{ "wazigc", t_linux_arm64, "wazigc-aarch64-linux-1.0.0-beta.1.tar.zst" },
        .{ "wazigc", t_macos_arm64, null },
        .{ "wazigc", t_windows_x64, null },
    };
    for (cases) |case| {
        const got = try tSelectTool(&wazig_assets, case[0], case[1]);
        if (case[2]) |want| {
            try std.testing.expectEqualStrings(want, got.?);
        } else {
            try std.testing.expectEqual(null, got);
        }
    }
}

test "selectAssetByName keeps exact and unique matches, and ambiguity for partial names" {
    const a = std.testing.allocator;
    for ([_][]const u8{ "wazigl-x86_64-windows-1.0.0-beta.1.zip", "wazigl-x86_64-windows" }) |name| {
        const selected = try selectAssetByNameForKeywords(a, &wazig_assets, name, t_macos_arm64);
        defer selected.deinit(a);
        try std.testing.expectEqualStrings("wazigl-x86_64-windows-1.0.0-beta.1.zip", selected.asset.name);
    }
    for ([_][]const u8{ "wazi", "linux", "wazigl-aarch64" }) |name| {
        const selected = try selectAssetByNameForKeywords(a, &wazig_assets, name, t_macos_arm64);
        defer selected.deinit(a);
        try std.testing.expect(selected == .ambiguous);
    }
}

test "selectAssetByName applies the host libc and skips variants with other tool names" {
    const assets = [_]Asset{
        .{ .name = "bun-linux-x64-musl.zip", .browser_download_url = "u" },
        .{ .name = "bun-linux-x64.zip", .browser_download_url = "u" },
        .{ .name = "bun-linux-x64.zip.sha256", .browser_download_url = "u" },
        .{ .name = "bun-linux-x64.sbom.json", .browser_download_url = "u" },
        .{ .name = "bun-types-linux-x64.zip", .browser_download_url = "u" },
    };
    try std.testing.expectEqualStrings("bun-linux-x64.zip", (try tSelectTool(&assets, "bun", t_linux_x64)).?);
    var musl = t_linux_x64;
    musl.libc = .musl;
    try std.testing.expectEqualStrings("bun-linux-x64-musl.zip", (try tSelectTool(&assets, "bun", musl)).?);
}

test "selectAssetByName selects only builds that suit the host" {
    const t_linux_musl: PlatformKeywords = .{ .os = t_linux_x64.os, .arch = t_linux_x64.arch, .libc = .musl };
    const Expected = union(enum) { tool: []const u8, no_platform_build, ambiguous };
    const cases = [_]struct { name: []const u8, plat: PlatformKeywords, assets: []const []const u8, expected: Expected }{
        // Release metadata is not a build.
        .{ .name = "llvm", .plat = t_macos_arm64, .assets = &.{
            "LLVM-23.1.8-Linux-X64.tar.xz", "LLVM-23.1.8-win64.exe", "LLVM-23.1.8-woa64.msi.jsonl",
        }, .expected = .no_platform_build },
        .{ .name = "releases", .plat = t_macos_arm64, .assets = &.{
            "RELEASES-arm64-macos", "RELEASES-x64-macos", "RELEASES-x64-win",
        }, .expected = .ambiguous },
        // Formats that cannot be extracted.
        .{ .name = "restic", .plat = t_macos_arm64, .assets = &.{
            "restic-0.20.0.tar.gz",          "restic_0.20.0_darwin_arm64.bz2",
            "restic_0.20.0_linux_amd64.bz2", "restic_0.20.0_windows_amd64.zip",
        }, .expected = .ambiguous },
        // A glibc build on a musl host.
        .{ .name = "deno", .plat = t_linux_musl, .assets = &.{
            "deno-x86_64-unknown-linux-gnu.zip", "deno-aarch64-apple-darwin.zip",
        }, .expected = .no_platform_build },
        .{ .name = "deno", .plat = t_linux_x64, .assets = &.{
            "deno-x86_64-unknown-linux-gnu.zip", "deno-aarch64-apple-darwin.zip",
        }, .expected = .{ .tool = "deno-x86_64-unknown-linux-gnu.zip" } },
        // A musl build that names no OS, beside a glibc build that says nothing.
        .{ .name = "wasmtime", .plat = t_linux_musl, .assets = &.{
            "wasmtime-v52.0.0-x86_64-linux.tar.xz", "wasmtime-v52.0.0-x86_64-musl.tar.xz",
        }, .expected = .{ .tool = "wasmtime-v52.0.0-x86_64-musl.tar.xz" } },
        .{ .name = "wasmtime", .plat = t_linux_x64, .assets = &.{
            "wasmtime-v52.0.0-x86_64-linux.tar.xz", "wasmtime-v52.0.0-x86_64-musl.tar.xz",
        }, .expected = .{ .tool = "wasmtime-v52.0.0-x86_64-linux.tar.xz" } },
        // Debian packages use glibc. Other unmarked builds are often static.
        .{ .name = "vivid", .plat = t_linux_musl, .assets = &.{
            "vivid_0.11.1_amd64.deb", "vivid-v0.11.1-x86_64-apple-darwin.tar.gz",
        }, .expected = .no_platform_build },
        .{ .name = "wazigc", .plat = t_linux_musl, .assets = &.{
            "wazigc-x86_64-linux-1.0.0-beta.1.tar.zst", "wazigc-aarch64-linux-1.0.0-beta.1.tar.zst",
        }, .expected = .{ .tool = "wazigc-x86_64-linux-1.0.0-beta.1.tar.zst" } },
        // One version written in several ways.
        .{ .name = "bat", .plat = t_linux_x64, .assets = &.{
            "bat-v0.27.0-x86_64-unknown-linux-gnu.tar.gz", "bat_0.27.0_amd64.deb", "bat-musl_0.27.0_amd64.deb",
        }, .expected = .{ .tool = "bat-v0.27.0-x86_64-unknown-linux-gnu.tar.gz" } },
        .{ .name = "helix", .plat = t_linux_x64, .assets = &.{
            "helix-25.07.1-x86_64-linux.tar.xz", "helix_25.7.1-1_amd64.deb",
        }, .expected = .{ .tool = "helix-25.07.1-x86_64-linux.tar.xz" } },
        .{ .name = "sops", .plat = t_macos_arm64, .assets = &.{
            "sops-v3.13.3.darwin", "sops-v3.13.3.darwin.arm64", "sops-v3.13.3.linux.arm64",
        }, .expected = .{ .tool = "sops-v3.13.3.darwin.arm64" } },
        .{ .name = "goreleaser", .plat = t_linux_x64, .assets = &.{
            "goreleaser_Linux_x86_64.tar.gz", "goreleaser_2.14.0_amd64.deb",
        }, .expected = .{ .tool = "goreleaser_Linux_x86_64.tar.gz" } },
        .{ .name = "bottom", .plat = t_linux_x64, .assets = &.{
            "bottom_x86_64-unknown-linux-gnu-2-17.tar.gz", "bottom_x86_64-unknown-linux-gnu.tar.gz", "bottom_0.15.0-1_amd64.deb",
        }, .expected = .{ .tool = "bottom_x86_64-unknown-linux-gnu.tar.gz" } },
        .{ .name = "prometheus", .plat = t_linux_x64, .assets = &.{
            "prometheus-3.17.0.dragonfly-amd64.tar.gz", "prometheus-3.17.0.linux-amd64.tar.gz",
        }, .expected = .{ .tool = "prometheus-3.17.0.linux-amd64.tar.gz" } },
        // Linux distributions, other systems, and x86 that is not spelled out.
        .{ .name = "plugin", .plat = t_macos_arm64, .assets = &.{
            "plugin-0.19.0-ubuntu20.04_aarch64.tar.gz", "plugin-0.19.0-manylinux_2_28_aarch64.tar.gz", "plugin-0.19.0-dragonfly-arm64.tar.gz",
        }, .expected = .no_platform_build },
        .{ .name = "plugin", .plat = t_linux_musl, .assets = &.{
            "plugin-0.19.0-ubuntu20.04_x86_64.tar.gz", "plugin-0.19.0-darwin_x86_64.tar.gz",
        }, .expected = .ambiguous },
        .{ .name = "shfmt", .plat = t_windows_arm64, .assets = &.{
            "shfmt_v3.15.0_windows_386.exe", "shfmt_v3.15.0_windows_amd64.exe",
        }, .expected = .no_platform_build },
        .{ .name = "shfmt", .plat = t_windows_x64, .assets = &.{
            "shfmt_v3.15.0_windows_386.exe", "shfmt_v3.15.0_windows_amd64.exe",
        }, .expected = .{ .tool = "shfmt_v3.15.0_windows_amd64.exe" } },
        .{ .name = "clangd", .plat = t_linux_arm64, .assets = &.{
            "clangd-linux-23.1.0.zip", "clangd-mac-23.1.0.zip",
        }, .expected = .no_platform_build },
        .{ .name = "clangd", .plat = t_macos_arm64, .assets = &.{
            "clangd-linux-23.1.0.zip", "clangd-mac-23.1.0.zip",
        }, .expected = .{ .tool = "clangd-mac-23.1.0.zip" } },
        // Several versions in one release.
        .{ .name = "cpython", .plat = t_macos_arm64, .assets = &.{
            "cpython-3.14.9+20261215-aarch64-apple-darwin-install_only.tar.gz",
            "cpython-3.15.3+20261215-aarch64-apple-darwin-install_only.tar.gz",
        }, .expected = .ambiguous },
        .{ .name = "foo", .plat = t_linux_x64, .assets = &.{
            "foo-x86_64-linux-v1.0.0.tar.gz", "foo-x86_64-linux-v2.0.0.tar.gz",
        }, .expected = .ambiguous },
        .{ .name = "foo", .plat = t_linux_x64, .assets = &.{
            "foo-1.0.0-dev.12-x86_64-linux.tar.gz", "foo-1.0.0-dev.13-x86_64-linux.tar.gz",
        }, .expected = .ambiguous },
        .{ .name = "foo", .plat = t_linux_x64, .assets = &.{
            "foo-1.0.0-beta.1-x86_64-linux.tar.gz", "foo_1.0.0~beta.1-1_amd64.deb",
        }, .expected = .{ .tool = "foo-1.0.0-beta.1-x86_64-linux.tar.gz" } },
        .{ .name = "dockerc", .plat = t_linux_x64, .assets = &.{
            "dockerc_aarch64-gnu", "dockerc_x86-64-gnu",
        }, .expected = .{ .tool = "dockerc_x86-64-gnu" } },
        .{ .name = "dockerc", .plat = .{ .os = &.{"linux"}, .arch = &.{ "x86", "i686", "i386" }, .libc = .gnu }, .assets = &.{
            "dockerc_aarch64-gnu", "dockerc_x86-64-gnu",
        }, .expected = .no_platform_build },
        // Word sizes instead of architectures.
        .{ .name = "trivy", .plat = t_linux_x64, .assets = &.{
            "trivy_0.77.0_Linux-32bit.tar.gz", "trivy_0.77.0_Linux-64bit.tar.gz", "trivy_0.77.0_Linux-ARM64.tar.gz",
        }, .expected = .{ .tool = "trivy_0.77.0_Linux-64bit.tar.gz" } },
        .{ .name = "trivy", .plat = t_linux_arm64, .assets = &.{
            "trivy_0.77.0_Linux-32bit.deb", "trivy_0.77.0_Linux-64bit.tar.gz", "trivy_0.77.0_macOS-ARM64.tar.gz",
        }, .expected = .no_platform_build },
        .{ .name = "protoc", .plat = t_windows_x64, .assets = &.{
            "protoc-37.1-win32.zip", "protoc-37.1-win64.zip", "protoc-37.1-linux-x86_64.zip",
        }, .expected = .{ .tool = "protoc-37.1-win64.zip" } },
        .{ .name = "protoc", .plat = t_linux_arm64, .assets = &.{
            "protoc-37.1-linux-ppcle_64.zip", "protoc-37.1-linux-x86_64.zip", "protoc-37.1-osx-aarch_64.zip",
        }, .expected = .no_platform_build },
        .{ .name = "esbuild", .plat = t_windows_x64, .assets = &.{
            "esbuild-win32-ia32.zip", "esbuild-win32-x64.zip", "esbuild-win32-arm64.zip",
        }, .expected = .{ .tool = "esbuild-win32-x64.zip" } },
        // A platform word in the tool's own name.
        .{ .name = "wasi-sdk", .plat = t_macos_arm64, .assets = &.{
            "wasi-sdk-35.0-arm64-macos.tar.gz", "wasi-sdk-35.0-x86_64-linux.tar.gz",
        }, .expected = .{ .tool = "wasi-sdk-35.0-arm64-macos.tar.gz" } },
        // Archives that name no system could hold anything.
        .{ .name = "foo", .plat = t_macos_arm64, .assets = &.{
            "foo-1.0.tar.gz", "foo-1.0.zip", "foo-1.0-src.zip",
        }, .expected = .ambiguous },
        .{ .name = "obsidian", .plat = t_macos_arm64, .assets = &.{
            "obsidian-1.16.2-arm64.tar.gz", "obsidian-1.16.2.tar.gz", "obsidian_1.16.2_amd64.deb", "Obsidian-1.16.2.exe",
        }, .expected = .no_platform_build },
        .{ .name = "youki", .plat = t_macos_arm64, .assets = &.{
            "youki-0.9.0-aarch64-gnu.tar.gz", "youki-0.9.0-aarch64-musl.tar.gz",
        }, .expected = .no_platform_build },
        .{ .name = "youki", .plat = t_linux_arm64, .assets = &.{
            "youki-0.9.0-aarch64-gnu.tar.gz", "youki-0.9.0-aarch64-musl.tar.gz",
        }, .expected = .{ .tool = "youki-0.9.0-aarch64-gnu.tar.gz" } },
        // Equally suitable builds: a plain archive, for a stated architecture.
        .{ .name = "zoxide", .plat = t_linux_x64, .assets = &.{
            "zoxide_0.11.0-1_amd64.deb", "zoxide-0.11.0-x86_64-unknown-linux-musl.tar.gz",
        }, .expected = .{ .tool = "zoxide-0.11.0-x86_64-unknown-linux-musl.tar.gz" } },
        .{ .name = "jq", .plat = t_linux_x64, .assets = &.{
            "jq-linux64", "jq-linux-amd64", "jq-linux-i386", "jq-linux-arm64",
        }, .expected = .{ .tool = "jq-linux-amd64" } },
        .{ .name = "wasmtime", .plat = t_windows_x64, .assets = &.{
            "wasmtime-v52.0.1-x86_64-mingw.zip", "wasmtime-v52.0.1-x86_64-windows.zip",
        }, .expected = .{ .tool = "wasmtime-v52.0.1-x86_64-windows.zip" } },
        // Variants that need something ghr cannot check.
        .{ .name = "textgen", .plat = t_linux_arm64, .assets = &.{
            "textgen-4.9-linux-arm64-cuda13.1.tar.gz", "textgen-4.9-linux-cpu.tar.gz",
        }, .expected = .ambiguous },
        .{ .name = "bun", .plat = t_linux_x64, .assets = &.{
            "bun-linux-x64-baseline.zip", "bun-linux-x64.zip", "bun-linux-x64-profile.zip",
        }, .expected = .{ .tool = "bun-linux-x64.zip" } },
        .{ .name = "foo", .plat = t_linux_x64, .assets = &.{
            "foo-linux-x86_64-v1.tar.gz", "foo-linux-x86_64-v2.tar.gz",
        }, .expected = .ambiguous },
        .{ .name = "foo", .plat = t_macos_arm64, .assets = &.{
            "foo-1.0-darwin_23-arm64.tar.gz", "foo-1.0-darwin_24-arm64.tar.gz",
        }, .expected = .ambiguous },
        // Files that belong to another platform, and source archives.
        .{ .name = "foo", .plat = t_macos_arm64, .assets = &.{
            "foo-1.0.exe", "foo_1.0_all.deb", "foo-1.0-src.tar.gz", "foo-1.0-linux-x64.zip",
        }, .expected = .no_platform_build },
    };
    const a = std.testing.allocator;
    for (cases) |case| {
        const assets = try a.alloc(Asset, case.assets.len);
        defer a.free(assets);
        for (case.assets, assets) |name, *asset| asset.* = .{ .name = name, .browser_download_url = "u" };
        const selected = try selectAssetByNameForKeywords(a, assets, case.name, case.plat);
        defer selected.deinit(a);
        errdefer std.debug.print("selecting {s} gave {t}\n", .{ case.name, selected });
        switch (case.expected) {
            .tool => |want| {
                try std.testing.expect(selected == .tool);
                try std.testing.expectEqualStrings(want, selected.tool.name);
            },
            .no_platform_build => try std.testing.expect(selected == .no_platform_build),
            .ambiguous => try std.testing.expect(selected == .ambiguous),
        }
    }
}

test "bare sources default to the wasm module named after the repository" {
    const a = std.testing.allocator;
    const assets = [_]Asset{
        .{ .name = "wazigl.tar.zst", .browser_download_url = "u" },
        .{ .name = "wazigl.tar.zst.ghr", .browser_download_url = "u" },
        .{ .name = "wazig.tar.zst", .browser_download_url = "u" },
        .{ .name = "wazig.tar.zst.ghr", .browser_download_url = "u" },
    };
    const named = try defaultWasmModules(a, &assets, "Wazig");
    defer a.free(named);
    try std.testing.expectEqual(@as(usize, 1), named.len);
    try std.testing.expectEqualStrings("wazig.tar.zst", named[0].name);

    const all = try defaultWasmModules(a, &assets, "zig");
    defer a.free(all);
    try std.testing.expectEqual(@as(usize, 2), all.len);

    const download = try selectDefaultDownload(a, std.testing.io, &wazig_assets, "wazig");
    defer download.deinit(a);
    try std.testing.expectEqualStrings("wazig.tar.zst", download.asset.name);
}

test "wazig v1.0.0-beta.2 installs its native build by default, and each tool by name" {
    const a = std.testing.allocator;
    const cases = [_]struct { plat: PlatformKeywords, wazig: []const u8, wazigb: ?[]const u8 = null }{
        .{ .plat = t_linux_x64, .wazig = "wazig-x86_64-linux-1.0.0-beta.2.tar.zst", .wazigb = "wazigb-x86_64-linux-1.0.0-beta.2.tar.zst" },
        .{ .plat = t_linux_arm64, .wazig = "wazig-aarch64-linux-1.0.0-beta.2.tar.zst", .wazigb = "wazigb-aarch64-linux-1.0.0-beta.2.tar.zst" },
        .{ .plat = t_macos_x64, .wazig = "wazig-x86_64-macos-1.0.0-beta.2.tar.zst" },
        .{ .plat = t_macos_arm64, .wazig = "wazig-aarch64-macos-1.0.0-beta.2.tar.zst" },
        .{ .plat = t_windows_x64, .wazig = "wazig-x86_64-windows-1.0.0-beta.2.zip" },
        .{ .plat = t_windows_arm64, .wazig = "wazig-aarch64-windows-1.0.0-beta.2.zip" },
    };
    for (cases) |case| {
        for ([_][]const u8{ "wazig", "Wazig" }) |repo| {
            const bare = try tDefaultAssets(a, &wazig_beta2_assets, repo, case.plat);
            defer bare.deinit(a);
            try std.testing.expectEqualStrings(case.wazig, bare.build.name);
        }
        try std.testing.expectEqualStrings(case.wazig, (try tSelectTool(&wazig_beta2_assets, "wazig", case.plat)).?);
        const wazigb = try tSelectTool(&wazig_beta2_assets, "wazigb", case.plat);
        if (case.wazigb) |want| try std.testing.expectEqualStrings(want, wazigb.?) else try std.testing.expectEqual(null, wazigb);
        const wazigi = try selectAssetByNameForKeywords(a, &wazig_beta2_assets, "wazigi", case.plat);
        defer wazigi.deinit(a);
        try std.testing.expectEqualStrings("wazigi.tar.zst", wazigi.asset.name);
    }

    // Without a build for the host, the other tools do not stand in for it.
    const freebsd = try tDefaultAssets(a, &wazig_beta2_assets, "wazig", t_freebsd_x64);
    defer freebsd.deinit(a);
    try std.testing.expectEqual(@as(usize, 6), freebsd.no_platform_build.len);
    for (freebsd.no_platform_build) |build| try std.testing.expectEqualStrings("wazig", assetToolName(build.name));
}

test "bare sources prefer the tool named after the repository" {
    const a = std.testing.allocator;
    const platforms = [_]PlatformKeywords{
        t_linux_x64, t_linux_arm64, t_macos_x64, t_macos_arm64, t_windows_x64, t_windows_arm64, t_freebsd_x64,
    };
    for (platforms) |plat| {
        const beta1 = try tDefaultAssets(a, &wazig_assets, "wazig", plat);
        defer beta1.deinit(a);
        try tExpectNames(&.{"wazig.tar.zst"}, beta1.modules);
    }

    const t_linux_musl: PlatformKeywords = .{ .os = t_linux_x64.os, .arch = t_linux_x64.arch, .libc = .musl };
    const Expected = union(enum) { modules: []const []const u8, pick: []const u8, build: []const u8, no_platform_build: []const []const u8, none };
    const cases = [_]struct { repo: []const u8 = "foo", assets: []const []const u8, plat: PlatformKeywords = t_macos_arm64, expected: Expected }{
        // Nothing is named after the repository.
        .{ .assets = &.{ "bar.wasm", "bar.wasm.ghr", "baz.wasm", "baz.wasm.ghr" }, .expected = .{ .modules = &.{ "bar.wasm", "baz.wasm" } } },
        .{ .assets = &.{ "bar.wasm", "bar.wasm.ghr", "foobar-arm64-macos.zip" }, .expected = .{ .modules = &.{"bar.wasm"} } },
        .{ .assets = &.{ "bar-arm64-macos.zip", "foobar-x64-linux.zip" }, .expected = .{ .pick = "bar-arm64-macos.zip" } },
        .{ .assets = &.{"bar-x64-linux.zip"}, .expected = .none },
        // The usual default has the name, however well a stricter choice would fit.
        .{ .assets = &.{ "foo.wasm", "foo.wasm.ghr", "foo-arm64-macos.zip" }, .expected = .{ .modules = &.{"foo.wasm"} } },
        .{ .assets = &.{ "foo-1.0.wasm", "foo-1.0.wasm.ghr", "foo-1.0-arm64-macos.zip" }, .expected = .{ .modules = &.{"foo-1.0.wasm"} } },
        .{ .assets = &.{ "foo-arm64-macos.zip", "foo-x64-linux.zip", "bar.wasm" }, .expected = .{ .pick = "foo-arm64-macos.zip" } },
        .{ .repo = "fnm", .plat = t_linux_arm64, .assets = &.{ "fnm-linux.zip", "fnm-macos.zip" }, .expected = .{ .pick = "fnm-linux.zip" } },
        .{ .repo = "tinygo", .plat = t_linux_arm64, .assets = &.{ "tinygo0.45.0.linux-arm64.tar.gz", "tinygo_0.45.0_arm64.deb" }, .expected = .{ .pick = "tinygo0.45.0.linux-arm64.tar.gz" } },
        .{ .repo = "rancher-desktop", .assets = &.{
            "Rancher.Desktop-1.25.0-mac.aarch64.zip", "Rancher.Desktop-1.25.0-mac.x86_64.zip", "rancher-desktop-linux-v1.25.0.zip",
        }, .expected = .{ .pick = "Rancher.Desktop-1.25.0-mac.aarch64.zip" } },
        // Another tool would be the usual default: wasm tools, or a platform pick.
        .{ .assets = &.{ "bar.wasm", "bar.wasm.ghr", "foo-arm64-macos.zip" }, .expected = .{ .build = "foo-arm64-macos.zip" } },
        .{ .assets = &.{ "bar.wasm", "bar.wasm.ghr", "baz.wasm", "baz.wasm.ghr", "foo-arm64-macos.zip" }, .expected = .{ .build = "foo-arm64-macos.zip" } },
        .{ .repo = "tinymist", .assets = &.{
            "tinymist-aarch64-apple-darwin.tar.gz", "tinymist-x86_64-apple-darwin.tar.gz", "typlite-aarch64-apple-darwin.tar.gz",
        }, .expected = .{ .build = "tinymist-aarch64-apple-darwin.tar.gz" } },
        // Such a tool does not stand in for one without a build for this platform,
        // but a pick whose name begins with the repository's may be that tool.
        .{ .assets = &.{ "bar.wasm", "bar.wasm.ghr", "foo-x64-linux.zip" }, .expected = .{ .no_platform_build = &.{"foo-x64-linux.zip"} } },
        .{ .repo = "eza", .assets = &.{ "eza_x86_64-unknown-linux-gnu.zip", "man-0.23.5.tar.gz" }, .expected = .{ .no_platform_build = &.{"eza_x86_64-unknown-linux-gnu.zip"} } },
        .{ .repo = "eza", .plat = t_windows_x64, .assets = &.{
            "eza.exe_x86_64-pc-windows-gnu.zip", "eza_x86_64-unknown-linux-gnu.zip", "man-0.23.5.tar.gz",
        }, .expected = .{ .pick = "eza.exe_x86_64-pc-windows-gnu.zip" } },
        .{ .repo = "csv", .plat = t_linux_x64, .assets = &.{ "csv-x64-windows.zip", "csv2json-x64-linux.zip" }, .expected = .{ .no_platform_build = &.{"csv-x64-windows.zip"} } },
        .{ .plat = t_linux_x64, .assets = &.{ "foo-linux-gnueabihf.tar.gz", "bar-linux-x64.tar.gz" }, .expected = .{ .no_platform_build = &.{"foo-linux-gnueabihf.tar.gz"} } },
        .{ .repo = "wasi-sdk", .plat = .{ .os = t_linux_x64.os, .arch = &.{ "riscv64gc", "riscv64" }, .libc = .gnu }, .assets = &.{
            "libclang_rt-35.0+m.tar.gz", "wasi-sdk-35.0-riscv64-linux.tar.gz", "wasi-sdk-35.0-x86_64-linux.tar.gz",
        }, .expected = .{ .build = "wasi-sdk-35.0-riscv64-linux.tar.gz" } },
        .{ .assets = &.{ "foo-lite.wasm", "foo-lite.wasm.ghr", "foo-x64-linux.zip" }, .expected = .{ .no_platform_build = &.{"foo-x64-linux.zip"} } },
        .{ .assets = &.{ "bar.wasm", "bar.wasm.ghr", "foo-x86_64-linux-gnu.zip" }, .plat = t_linux_musl, .expected = .{ .no_platform_build = &.{"foo-x86_64-linux-gnu.zip"} } },
        // Uncertain: a variant, two versions, a name without a platform, and a
        // package ghr cannot install.
        .{ .assets = &.{ "bar.wasm", "bar.wasm.ghr", "foo-arm64-macos-debug.zip", "foo-x64-linux.zip" }, .expected = .{ .modules = &.{"bar.wasm"} } },
        .{ .assets = &.{ "bar.wasm", "bar.wasm.ghr", "foo-1.0-arm64-macos.zip", "foo-2.0-arm64-macos.zip" }, .expected = .{ .modules = &.{"bar.wasm"} } },
        .{ .assets = &.{ "bar.wasm", "bar.wasm.ghr", "foo" }, .expected = .{ .modules = &.{"bar.wasm"} } },
        .{ .assets = &.{ "bar.wasm", "bar.wasm.ghr", "foo-x64-linux.zip", "foo-macos.dmg" }, .expected = .{ .modules = &.{"bar.wasm"} } },
        .{ .assets = &.{ "bar.wasm", "bar.wasm.ghr", "foo-x64-linux.zip", "foo-mac-arm64.dmg" }, .expected = .{ .modules = &.{"bar.wasm"} } },
        .{ .assets = &.{ "bar-arm64-macos.zip", "foo-arm64-macos-1.2.3.symbols.zip" }, .expected = .{ .pick = "bar-arm64-macos.zip" } },
        .{ .assets = &.{ "bar.wasm", "bar.wasm.ghr", "foo-linux", "foo-linux.arm64.rpm" }, .plat = t_linux_arm64, .expected = .{ .modules = &.{"bar.wasm"} } },
        // Files that mention this system but only describe builds.
        .{ .assets = &.{ "bar.wasm", "bar.wasm.ghr", "foo-x64-macos.zip", "foo-x64-macos.zip.sha256" }, .expected = .{ .no_platform_build = &.{"foo-x64-macos.zip"} } },
        .{ .assets = &.{ "bar.wasm", "bar.wasm.ghr", "foo-x64-macos.zip", "foo-x64-macos.zip.sha256.txt" }, .expected = .{ .no_platform_build = &.{"foo-x64-macos.zip"} } },
        .{ .assets = &.{ "bar.wasm", "bar.wasm.ghr", "foo-x64-macos.zip", "foo-x64-macos.zip.minisig2" }, .expected = .{ .no_platform_build = &.{"foo-x64-macos.zip"} } },
        .{ .assets = &.{ "bar.wasm", "bar.wasm.ghr", "foo-x64-macos.zip", "foo-x64-macos-sbom.xml" }, .expected = .{ .no_platform_build = &.{"foo-x64-macos.zip"} } },
    };
    for (cases) |case| {
        const assets = try a.alloc(Asset, case.assets.len);
        defer a.free(assets);
        for (case.assets, assets) |name, *asset| asset.* = .{ .name = name, .browser_download_url = "u" };
        const selected = try tDefaultAssets(a, assets, case.repo, case.plat);
        defer selected.deinit(a);
        errdefer std.debug.print("{s} from {s} and {d} more gave {t}\n", .{ case.repo, case.assets[0], case.assets.len - 1, selected });
        try std.testing.expectEqual(std.meta.activeTag(case.expected), @as(std.meta.Tag(Expected), switch (selected) {
            .modules => .modules,
            .pick => .pick,
            .build => .build,
            .no_platform_build => .no_platform_build,
            .none => .none,
        }));
        switch (case.expected) {
            .modules => |want| try tExpectNames(want, selected.modules),
            .no_platform_build => |want| try tExpectNames(want, selected.no_platform_build),
            .pick => |want| try std.testing.expectEqualStrings(want, selected.pick.name),
            .build => |want| try std.testing.expectEqualStrings(want, selected.build.name),
            .none => {},
        }
    }
}

test "isSidecarAsset classifies sidecars and primaries" {
    try std.testing.expect(isSidecarAsset("petstore-test.wasm.ghr"));
    try std.testing.expect(isSidecarAsset("petstore-test.wasm.minisig"));
    try std.testing.expect(isSidecarAsset("tool.tar.gz.sigstore.json"));
    try std.testing.expect(isSidecarAsset("tool.tar.gz.sha256"));
    try std.testing.expect(!isSidecarAsset("petstore-test.wasm"));
    try std.testing.expect(!isSidecarAsset("tool-linux-amd64.tar.gz"));
}

test "preflightVerification requires a minisign sidecar only when a key is supplied" {
    const key = "RWSGOq2NVecA2UPNdBUZykf1CCb147pkmdtYxgb3Ti+JO/wCYvhbAb/U";
    const unsigned = [_]Asset{
        .{ .name = "tool.tar.xz", .browser_download_url = "https://example.invalid/a" },
    };
    const signed = [_]Asset{
        unsigned[0],
        .{ .name = "tool.tar.xz.minisig", .browser_download_url = "https://example.invalid/b" },
    };
    var err = std.Io.Writer.Allocating.init(std.testing.allocator);
    defer err.deinit();

    try preflightVerification(&unsigned, "tool.tar.xz", .{}, null, &err.writer);
    try preflightVerification(&signed, "tool.tar.xz", .{}, null, &err.writer);
    try preflightVerification(&signed, "tool.tar.xz", .{}, key, &err.writer);
    try std.testing.expectEqualStrings("", err.written());

    try std.testing.expectError(error.MinisignSidecarMissing, preflightVerification(
        &unsigned,
        "tool.tar.xz",
        .{},
        key,
        &err.writer,
    ));
    try std.testing.expectError(error.MinisignPubKeyParseError, preflightVerification(
        &signed,
        "tool.tar.xz",
        .{},
        "not a key",
        &err.writer,
    ));
    try std.testing.expectError(error.MinisignPubKeyParseError, preflightVerification(
        &unsigned,
        "tool.tar.xz",
        .{},
        "not a key",
        &err.writer,
    ));
    try std.testing.expect(std.mem.indexOf(u8, err.written(), "no 'tool.tar.xz.minisig' sidecar") != null);
    try std.testing.expect(std.mem.indexOf(u8, err.written(), "not a valid minisign public key") != null);

    var skipped_err = std.Io.Writer.Allocating.init(std.testing.allocator);
    defer skipped_err.deinit();
    try preflightVerification(&unsigned, "tool.tar.xz", .{ .skip_minisign = true }, key, &skipped_err.writer);
    try preflightVerification(&unsigned, "tool.tar.xz", .{ .skip_verify = true }, key, &skipped_err.writer);
    try std.testing.expectEqualStrings("", skipped_err.written());
}

test "verifyDownloadedAssetMinisign requires a sidecar when a key is supplied" {
    const a = std.testing.allocator;
    // No --minisign value AND no sidecar → silent .no_verification.
    var out_writer = std.Io.Writer.Allocating.init(a);
    defer out_writer.deinit();
    var err_buf: [256]u8 = undefined;
    var err_writer = std.Io.Writer.Discarding.init(&err_buf);

    const assets = [_]Asset{
        .{ .name = "tool.tar.xz", .browser_download_url = "https://example.invalid/a" },
        .{ .name = "tool.tar.xz.sha256", .browser_download_url = "https://example.invalid/b" },
    };

    const none_outcome = try verifyDownloadedAssetMinisign(
        a,
        std.testing.io,
        "/tmp/should/not/be/used",
        &assets,
        "tool.tar.xz",
        "/tmp/should/not/exist",
        null,
        null,
        null,
        &out_writer.writer,
        &err_writer.writer,
    );
    try std.testing.expectEqual(VerifyOutcome.no_verification, none_outcome);
    try std.testing.expectEqualStrings("", out_writer.written());

    // --minisign set but no sidecar in the asset list → fail-closed.
    // Use a valid pubkey so we get past parsePublicKey.
    const valid_pubkey = "RWSGOq2NVecA2UPNdBUZykf1CCb147pkmdtYxgb3Ti+JO/wCYvhbAb/U";
    try std.testing.expectError(error.MinisignSidecarMissing, verifyDownloadedAssetMinisign(
        a,
        std.testing.io,
        "/tmp/should/not/be/used",
        &assets,
        "tool.tar.xz",
        "/tmp/should/not/exist",
        null,
        null,
        valid_pubkey,
        &out_writer.writer,
        &err_writer.writer,
    ));

    // --minisign set with a garbage value → parse error fast-path, also
    // no network or disk touched.
    try std.testing.expectError(error.MinisignPubKeyParseError, verifyDownloadedAssetMinisign(
        a,
        std.testing.io,
        "/tmp/should/not/be/used",
        &assets,
        "tool.tar.xz",
        "/tmp/should/not/exist",
        null,
        null,
        "not a real minisign pubkey",
        &out_writer.writer,
        &err_writer.writer,
    ));
}

test "verifyDownloadedAssetMinisign notes an unverified published sidecar without a key" {
    const a = std.testing.allocator;
    var out_writer = std.Io.Writer.Allocating.init(a);
    defer out_writer.deinit();
    var err_writer = std.Io.Writer.Allocating.init(a);
    defer err_writer.deinit();

    const assets = [_]Asset{
        .{ .name = "tool.tar.xz", .browser_download_url = "https://example.invalid/a" },
        .{ .name = "tool.tar.xz.minisig", .browser_download_url = "https://example.invalid/b" },
    };

    // The invalid URL and nonexistent paths ensure no network or disk
    // access is needed to report an unverified signature.
    const outcome = try verifyDownloadedAssetMinisign(
        a,
        std.testing.io,
        "/tmp/should/not/be/used",
        &assets,
        "tool.tar.xz",
        "/tmp/should/not/exist",
        null,
        null,
        null,
        &out_writer.writer,
        &err_writer.writer,
    );
    try std.testing.expectEqual(VerifyOutcome.no_verification, outcome);
    try std.testing.expectEqualStrings(
        "note: minisign signature 'tool.tar.xz.minisig' was not verified (no minisign key supplied)\n",
        out_writer.written(),
    );
    try std.testing.expectEqualStrings("", err_writer.written());
}

test "verifyAssetOnDisk keeps other verifiers active without a minisign key" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    try tmp.dir.writeFile(io, .{ .sub_path = "tool.tar.xz", .data = "abc" });
    var path_buf: [Dir.max_path_bytes]u8 = undefined;
    const path_len = try tmp.dir.realPathFile(io, "tool.tar.xz", &path_buf);
    const path = path_buf[0..path_len];
    const assets = [_]Asset{
        .{
            .name = "tool.tar.xz",
            .browser_download_url = "https://example.invalid/a",
            .digest = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        },
        .{ .name = "tool.tar.xz.minisig", .browser_download_url = "https://example.invalid/b" },
    };
    var out = std.Io.Writer.Allocating.init(std.testing.allocator);
    defer out.deinit();
    var err = std.Io.Writer.Allocating.init(std.testing.allocator);
    defer err.deinit();

    const outcome = try verifyAssetOnDisk(
        std.testing.allocator,
        io,
        path,
        &assets,
        "tool.tar.xz",
        path,
        null,
        null,
        .{ .skip_attestation = true, .skip_authenticode = true },
        null,
        null,
        &out.writer,
        &err.writer,
    );
    try std.testing.expectEqual(VerifyOutcome.github_digest_verified, outcome);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "verified github sha256") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "minisign signature 'tool.tar.xz.minisig' was not verified") != null);
    try std.testing.expectEqualStrings("", err.written());

    try tmp.dir.writeFile(io, .{ .sub_path = "tool.tar.xz", .data = "tampered" });
    try std.testing.expectError(error.ChecksumMismatch, verifyAssetOnDisk(
        std.testing.allocator,
        io,
        path,
        &assets,
        "tool.tar.xz",
        path,
        null,
        null,
        .{ .skip_attestation = true, .skip_authenticode = true },
        null,
        null,
        &out.writer,
        &err.writer,
    ));
}

test "outcome ranking implements the documented precedence" {
    // github-attestation > sigstore > minisign > authenticode > checksum
    // > github-digest > nothing.
    const ordered = [_]VerifyOutcome{
        .no_verification,
        .github_digest_verified,
        .sha256_verified,
        .authenticode_verified,
        .minisign_verified,
        .sigstore_verified,
        .github_attestation_verified,
    };
    for (ordered[1..], 0..) |stronger, i| {
        try std.testing.expect(outcomeRank(stronger) > outcomeRank(ordered[i]));
    }
    try std.testing.expectEqual(
        outcomeRank(.no_verification),
        outcomeRank(.skipped),
    );
}

test "strongestOutcome picks the highest-ranked success regardless of order" {
    try std.testing.expectEqual(
        VerifyOutcome.github_attestation_verified,
        strongestOutcome(&.{ .sha256_verified, .github_attestation_verified, .sigstore_verified }),
    );
    // Install previously reported "authenticode" here because it assigned
    // the label after minisign; ranking makes both pipelines agree.
    try std.testing.expectEqual(
        VerifyOutcome.minisign_verified,
        strongestOutcome(&.{ .minisign_verified, .authenticode_verified }),
    );
    try std.testing.expectEqual(
        VerifyOutcome.sha256_verified,
        strongestOutcome(&.{ .github_digest_verified, .sha256_verified }),
    );
    try std.testing.expectEqual(
        VerifyOutcome.no_verification,
        strongestOutcome(&.{ .no_verification, .skipped }),
    );
    try std.testing.expectEqual(
        VerifyOutcome.no_verification,
        strongestOutcome(&.{}),
    );
}

test "outcomeLabel matches the recorded ghr.json method names" {
    try std.testing.expectEqualStrings("github-attestation", outcomeLabel(.github_attestation_verified).?);
    try std.testing.expectEqualStrings("sigstore", outcomeLabel(.sigstore_verified).?);
    try std.testing.expectEqualStrings("minisign", outcomeLabel(.minisign_verified).?);
    try std.testing.expectEqualStrings("authenticode", outcomeLabel(.authenticode_verified).?);
    try std.testing.expectEqualStrings("checksum", outcomeLabel(.sha256_verified).?);
    try std.testing.expectEqualStrings("github-digest", outcomeLabel(.github_digest_verified).?);
    try std.testing.expectEqualStrings("skipped", outcomeLabel(.skipped).?);
    try std.testing.expectEqual(@as(?[]const u8, null), outcomeLabel(.no_verification));
}

test "canonicalRepository prefers the release body over the requested slug" {
    // `github/hub` still resolves, but GitHub files the release — and any
    // attestation — under `mislav/hub`.
    const renamed = canonicalRepository(.{
        .tag_name = "v2.14.2",
        .assets = &.{},
        .html_url = "https://github.com/mislav/hub/releases/tag/v2.14.2",
    }).?;
    try std.testing.expectEqualStrings("mislav", renamed.owner);
    try std.testing.expectEqualStrings("hub", renamed.repo);

    // Trailing path segments beyond `owner/repo` are ignored, and a URL
    // that stops at the repo still parses.
    const bare = canonicalRepository(.{
        .tag_name = "v1",
        .assets = &.{},
        .html_url = "https://github.com/owner/repo",
    }).?;
    try std.testing.expectEqualStrings("owner", bare.owner);
    try std.testing.expectEqualStrings("repo", bare.repo);

    // Anything unparseable falls back to the caller's slug.
    for ([_]?[]const u8{
        null,
        "https://example.com/owner/repo/releases/tag/v1",
        "https://github.com/owner",
        "https://github.com//repo/releases",
        "https://github.com/owner//releases",
    }) |html_url| {
        try std.testing.expectEqual(
            @as(?attestation.Repository, null),
            canonicalRepository(.{ .tag_name = "v1", .assets = &.{}, .html_url = html_url }),
        );
    }
}
