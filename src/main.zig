const std = @import("std");
const build_options = @import("build_options");
const Dirs = @import("dirs.zig").Dirs;
const dns = @import("dns.zig");
const install = @import("install.zig");
const download = @import("download.zig");
const ensurepath = @import("ensurepath.zig");
const validate = @import("validate.zig");
const minisign_cmd = @import("minisign_cmd.zig");
const release_mod = @import("release.zig");
const link = @import("link.zig");
const install_state = @import("install_state.zig");
const install_request = @import("install_request.zig");
const VerificationPolicy = @import("install_state_write.zig").VerificationPolicy;
const minisign = @import("minisign.zig");
const http = @import("http.zig");
const auth = @import("auth.zig");

pub const version = build_options.version;

const Io = std.Io;
const Writer = Io.Writer;

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    // Resolve host names even where `/etc/resolv.conf` defeats the standard
    // library's parser, such as WSL on a corporate network. See `dns.zig`.
    // Zig 0.17 still rejects lines longer than its 512-byte reader buffer.
    const io = dns.wrap(init.io);
    const environ = init.environ_map;
    http.configureProcessCaBundle(environ);

    var stdout_buf: [4096]u8 = undefined;
    var stdout = Io.File.stdout().writer(io, &stdout_buf);
    defer stdout.interface.flush() catch {};

    var stderr_buf: [4096]u8 = undefined;
    var stderr = Io.File.stderr().writer(io, &stderr_buf);
    defer stderr.interface.flush() catch {};

    {
        var help_args_iter = try init.minimal.args.iterateAllocator(allocator);
        defer help_args_iter.deinit();
        _ = help_args_iter.skip();

        var help_args: std.ArrayListUnmanaged([]const u8) = .empty;
        defer help_args.deinit(allocator);
        while (help_args_iter.next()) |arg| {
            try help_args.append(allocator, arg);
        }
        if (detectHelpTopic(help_args.items)) |topic| {
            try printHelpTopic(topic, &stdout.interface);
            return;
        }
    }

    var args = try init.minimal.args.iterateAllocator(allocator);
    defer args.deinit();
    _ = args.skip();

    const cmd_str = args.next() orelse {
        try printUsage(&stdout.interface);
        return;
    };

    if (eql(cmd_str, "version")) {
        const version_arg = args.next();
        if (version_arg == null) {
            try stdout.interface.print("{s}\n", .{version});
            return;
        }
        if (!eql(version_arg.?, "--target")) {
            try stderr.interface.print("error: unexpected argument '{s}' for 'ghr version'\n", .{version_arg.?});
            try stderr.interface.flush();
            std.process.exit(1);
        }
        if (args.next()) |arg| {
            try stderr.interface.print("error: unexpected argument '{s}' for 'ghr version'\n", .{arg});
            try stderr.interface.flush();
            std.process.exit(1);
        }
        const builtin = @import("builtin");
        try stdout.interface.print("{t}-{t}-{t}\n", .{
            builtin.target.os.tag,
            builtin.target.cpu.arch,
            builtin.target.abi,
        });
        return;
    }
    if (eql(cmd_str, "path")) {
        try cmdPath(allocator, io, environ, &args, &stdout.interface, &stderr.interface);
    } else if (eql(cmd_str, "list")) {
        var format: ListFormat = .install;
        var format_flag: ?[]const u8 = null;
        while (args.next()) |arg| {
            const requested_format: ListFormat = if (eql(arg, "--ids"))
                .ids
            else if (eql(arg, "--tags"))
                .tags
            else if (eql(arg, "--install"))
                .install
            else if (eql(arg, "--full"))
                .human
            else if (eql(arg, "--json"))
                .json
            else {
                try stderr.interface.print("error: unexpected argument '{s}' for 'ghr list'\n", .{arg});
                try stderr.interface.flush();
                std.process.exit(1);
            };
            if (format_flag) |previous_flag| {
                if (format != requested_format) {
                    try stderr.interface.print("error: '{s}' and '{s}' cannot be combined\n", .{ previous_flag, arg });
                    try stderr.interface.print("  hint: choose '--ids' for bare ids, '--tags' for raw arguments, '--install' for install commands, '--full' for a human report, or '--json' for full records\n", .{});
                    try stderr.interface.flush();
                    std.process.exit(1);
                }
            } else {
                format_flag = arg;
            }
            format = requested_format;
        }
        const damaged = try cmdList(allocator, environ, io, &stdout.interface, &stderr.interface, format);
        try stdout.interface.flush();
        try stderr.interface.flush();
        if (damaged) std.process.exit(1);
    } else if (eql(cmd_str, "install")) {
        var debug = false;
        var no_auth = false;
        var skip_verify = false;
        var skip_checksum = false;
        var skip_minisign = false;
        var skip_sigstore = false;
        var skip_attestation = false;
        var skip_authenticode = false;
        var keep_going = false;
        var print_cache_key = false;
        var single_request = false;
        var cli_hostname: ?[]const u8 = null;
        var minisign_pubkey: ?[]const u8 = null;
        // Positional tokens are handed to `install_request` verbatim: sources,
        // quoted query tokens, and bare minisign keys are classified there so
        // one grammar governs the whole invocation.
        var tokens: std.ArrayListUnmanaged([]const u8) = .empty;
        defer tokens.deinit(allocator);
        var bin_filters: std.ArrayListUnmanaged([]const u8) = .empty;
        defer bin_filters.deinit(allocator);
        while (args.next()) |arg| {
            if (eql(arg, "--debug")) {
                debug = true;
            } else if (eql(arg, "-h") or eql(arg, "--hostname")) {
                const v = args.next() orelse {
                    try stderr.interface.print("error: '{s}' requires a hostname value\n", .{arg});
                    try stderr.interface.flush();
                    std.process.exit(1);
                };
                cli_hostname = v;
            } else if (eql(arg, "--no-auth")) {
                no_auth = true;
            } else if (eql(arg, "--skip-verify")) {
                skip_verify = true;
            } else if (eql(arg, "--skip-checksum")) {
                skip_checksum = true;
            } else if (eql(arg, "--skip-minisign")) {
                skip_minisign = true;
            } else if (eql(arg, "--skip-sigstore")) {
                skip_sigstore = true;
            } else if (eql(arg, "--skip-attestation")) {
                skip_attestation = true;
            } else if (eql(arg, "--skip-authenticode")) {
                skip_authenticode = true;
            } else if (eql(arg, "--keep-going")) {
                keep_going = true;
            } else if (eql(arg, "--print-cache-key")) {
                print_cache_key = true;
            } else if (eql(arg, "--single-request")) {
                single_request = true;
            } else if (eql(arg, "--minisign")) {
                const v = args.next() orelse {
                    try stderr.interface.print("error: '--minisign' requires a base64 minisign public key value\n", .{});
                    try stderr.interface.flush();
                    std.process.exit(1);
                };
                // Checked here so a malformed key fails before any download,
                // and identically to a per-request `?minisign=` value.
                if (!minisign.looksLikePubKey(v)) {
                    try stderr.interface.print(
                        "error: '--minisign' value is not a base64 minisign public key\n",
                        .{},
                    );
                    try stderr.interface.flush();
                    std.process.exit(1);
                }
                minisign_pubkey = v;
            } else if (eql(arg, "--bin")) {
                const v = args.next() orelse {
                    try stderr.interface.print("error: '--bin' requires an installed command name\n", .{});
                    try stderr.interface.flush();
                    std.process.exit(1);
                };
                try bin_filters.append(allocator, v);
            } else {
                try tokens.append(allocator, arg);
            }
        }
        const gates: release_mod.VerifyGates = .{
            .skip_verify = skip_verify,
            .skip_checksum = skip_checksum,
            .skip_minisign = skip_minisign,
            .skip_sigstore = skip_sigstore,
            .skip_attestation = skip_attestation,
            .skip_authenticode = skip_authenticode,
        };
        if (single_request and !print_cache_key) {
            try stderr.interface.print(
                "error: '--single-request' requires '--print-cache-key'\n",
                .{},
            );
            try stderr.interface.flush();
            std.process.exit(1);
        }
        const github_host = auth.resolveGithubHost(cli_hostname, environ) catch {
            try stderr.interface.print(
                "error: invalid GitHub hostname '{s}'\n",
                .{cli_hostname orelse (environ.get("GH_HOST") orelse "")},
            );
            try stderr.interface.flush();
            std.process.exit(1);
        };
        const install_options: install.InstallOptions = .{
            .debug = debug,
            .no_auth = no_auth,
            .github_host = github_host,
            .gates = gates,
            .minisign_pubkey_b64 = minisign_pubkey,
            .bin_filters = bin_filters.items,
            .keep_going = keep_going,
        };
        const result = if (print_cache_key)
            install.cmdInstallCacheKey(
                allocator,
                io,
                tokens.items,
                &stdout.interface,
                &stderr.interface,
                install_options,
                single_request,
            )
        else
            install.cmdInstallRequests(
                allocator,
                io,
                environ,
                tokens.items,
                &stdout.interface,
                &stderr.interface,
                install_options,
            );
        result catch |err| switch (err) {
            error.MissingInstallSpec,
            error.BinFilterRequiresSingleSpec,
            error.InvalidInstallRequest,
            error.InstallPlanRejected,
            error.InstallFailed,
            => {
                try stdout.interface.flush();
                try stderr.interface.flush();
                std.process.exit(1);
            },
            else => return err,
        };
    } else if (eql(cmd_str, "uninstall")) {
        var specs: std.ArrayListUnmanaged([]const u8) = .empty;
        defer specs.deinit(allocator);
        while (args.next()) |arg| {
            try specs.append(allocator, arg);
        }
        if (specs.items.len == 0) {
            try stderr.interface.print("error: 'ghr uninstall' requires <id>\n", .{});
            try stderr.interface.flush();
            std.process.exit(1);
        }
        install.cmdUninstall(allocator, io, environ, specs.items, &stdout.interface, &stderr.interface) catch |err| switch (err) {
            error.UninstallTargetNotFound,
            error.UninstallStateUnusable,
            error.UninstallFailed,
            => {
                try stdout.interface.flush();
                try stderr.interface.flush();
                std.process.exit(1);
            },
            else => return err,
        };
    } else if (eql(cmd_str, "download")) {
        try download.cmdDownload(allocator, io, environ, &args, &stdout.interface, &stderr.interface);
    } else if (eql(cmd_str, "link")) {
        try runLinkCmd(allocator, io, environ, &args, &stdout.interface, &stderr.interface, .link);
    } else if (eql(cmd_str, "unlink")) {
        try runLinkCmd(allocator, io, environ, &args, &stdout.interface, &stderr.interface, .unlink);
    } else if (eql(cmd_str, "validate")) {
        try validate.cmdValidate(allocator, io, &args, &stdout.interface, &stderr.interface);
    } else if (eql(cmd_str, "minisign")) {
        try minisign_cmd.cmdMinisign(allocator, io, environ, &args, &stdout.interface, &stderr.interface);
    } else {
        try stderr.interface.print("error: unknown command '{s}'\n\n", .{cmd_str});
        try printUsage(&stderr.interface);
        try stderr.interface.flush();
        std.process.exit(1);
    }
}

const HelpTopic = enum {
    root,
    list,
    install,
    uninstall,
    download,
    link,
    unlink,
    path,
    path_add,
    path_bin,
    path_tools,
    path_cache,
    validate,
    validate_strip_authenticode,
    minisign,
    minisign_generate,
    minisign_sign,
    version,
};

fn detectHelpTopic(args: []const []const u8) ?HelpTopic {
    if (args.len == 0) return null;
    if (isHelpFlag(args[0])) return .root;

    const command = args[0];
    if (eql(command, "path")) {
        return detectNestedHelpTopic(args[1..], &.{
            .{ "add", .path_add },
            .{ "bin", .path_bin },
            .{ "tools", .path_tools },
            .{ "cache", .path_cache },
        }, .path);
    }
    if (eql(command, "validate")) {
        return detectNestedHelpTopic(args[1..], &.{
            .{ "strip-authenticode", .validate_strip_authenticode },
        }, .validate);
    }
    if (eql(command, "minisign")) {
        if (args.len >= 2 and eql(args[1], "generate")) {
            return if (containsLongHelpFlag(args[2..])) .minisign_generate else null;
        }
        return detectNestedHelpTopic(args[1..], &.{
            .{ "generate", .minisign_generate },
            .{ "sign", .minisign_sign },
        }, .minisign);
    }
    if (eql(command, "install")) {
        return if (containsLongHelpFlag(args[1..])) .install else null;
    }
    if (eql(command, "download")) {
        return if (containsLongHelpFlag(args[1..])) .download else null;
    }
    if (!containsHelpFlag(args[1..])) return null;

    if (eql(command, "list")) return .list;
    if (eql(command, "uninstall")) return .uninstall;
    if (eql(command, "link")) return .link;
    if (eql(command, "unlink")) return .unlink;
    if (eql(command, "version")) return .version;
    return null;
}

fn detectNestedHelpTopic(
    args: []const []const u8,
    subcommands: []const struct { []const u8, HelpTopic },
    parent: HelpTopic,
) ?HelpTopic {
    if (args.len == 0) return null;
    if (isHelpFlag(args[0])) return parent;
    if (!containsHelpFlag(args[1..])) return null;

    for (subcommands) |subcommand| {
        if (eql(args[0], subcommand[0])) return subcommand[1];
    }
    return null;
}

fn containsHelpFlag(args: []const []const u8) bool {
    for (args) |arg| {
        if (isHelpFlag(arg)) return true;
    }
    return false;
}

fn containsLongHelpFlag(args: []const []const u8) bool {
    for (args) |arg| {
        if (eql(arg, "--help")) return true;
    }
    return false;
}

fn isHelpFlag(arg: []const u8) bool {
    return eql(arg, "-h") or eql(arg, "--help");
}

fn printHelpTopic(topic: HelpTopic, w: *Writer) !void {
    switch (topic) {
        .root => try printUsage(w),
        .list => try printListUsage(w),
        .install => try printInstallUsage(w),
        .uninstall => try printUninstallUsage(w),
        .download => try download.printDownloadUsage(w),
        .link => try printLinkUsage(w),
        .unlink => try printUnlinkUsage(w),
        .path => try printPathUsage(w),
        .path_add => try printPathAddUsage(w),
        .path_bin => try printPathDirectoryUsage(w, "bin", "Print the bin directory"),
        .path_tools => try printPathDirectoryUsage(w, "tools", "Print the tool storage directory"),
        .path_cache => try printPathDirectoryUsage(w, "cache", "Print the download cache directory"),
        .validate => try validate.printUsage(w),
        .validate_strip_authenticode => try validate.printStripUsage(w),
        .minisign => try minisign_cmd.printUsage(w),
        .minisign_generate => try minisign_cmd.printGenerateUsage(w),
        .minisign_sign => try minisign_cmd.printSignUsage(w),
        .version => try printVersionUsage(w),
    }
}

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

fn cmdPath(
    allocator: std.mem.Allocator,
    io: Io,
    environ: *const std.process.Environ.Map,
    args: *std.process.Args.Iterator,
    w: *Writer,
    err_w: *Writer,
) !void {
    const sub = args.next() orelse {
        try printPathUsage(err_w);
        try err_w.flush();
        std.process.exit(1);
    };

    if (eql(sub, "add") or eql(sub, "ensure")) {
        var dry_run = false;
        while (args.next()) |arg| {
            if (eql(arg, "--dry-run")) {
                dry_run = true;
            } else {
                try err_w.print("error: unknown flag '{s}' for 'ghr path {s}'\n", .{ arg, sub });
                try err_w.flush();
                std.process.exit(1);
            }
        }
        try ensurepath.cmdEnsurePath(allocator, io, environ, dry_run, w, err_w);
        return;
    }

    if (eql(sub, "bin") or eql(sub, "tools") or eql(sub, "cache")) {
        if (args.next()) |arg| {
            try err_w.print("error: unexpected argument '{s}' for 'ghr path {s}'\n", .{ arg, sub });
            try err_w.flush();
            std.process.exit(1);
        }
        const d = try Dirs.detect(allocator, environ);
        defer d.deinit();
        if (eql(sub, "bin")) {
            try w.print("{s}\n", .{d.bin});
        } else if (eql(sub, "tools")) {
            try w.print("{s}\n", .{d.tools});
        } else {
            try w.print("{s}\n", .{d.cache});
        }
        return;
    }

    try err_w.print("error: unknown subcommand '{s}' for 'ghr path'\n\n", .{sub});
    try printPathUsage(err_w);
    try err_w.flush();
    std.process.exit(1);
}

const LinkKind = enum { link, unlink };

fn runLinkCmd(
    allocator: std.mem.Allocator,
    io: Io,
    environ: *const std.process.Environ.Map,
    args: *std.process.Args.Iterator,
    w: *Writer,
    err_w: *Writer,
    kind: LinkKind,
) !void {
    var spec: ?[]const u8 = null;
    var force_path = false;
    var force_id = false;
    var filters: std.ArrayListUnmanaged([]const u8) = .empty;
    defer filters.deinit(allocator);

    while (args.next()) |arg| {
        if (eql(arg, "--bin")) {
            const v = args.next() orelse {
                try err_w.print("error: '--bin' requires a bin name\n", .{});
                try err_w.flush();
                std.process.exit(1);
            };
            try filters.append(allocator, v);
        } else if (eql(arg, "--path")) {
            force_path = true;
        } else if (eql(arg, "--id")) {
            force_id = true;
        } else if (std.mem.startsWith(u8, arg, "--")) {
            try err_w.print("error: unknown flag '{s}' for 'ghr {s}'\n", .{ arg, @tagName(kind) });
            try err_w.flush();
            std.process.exit(1);
        } else {
            if (spec != null) {
                try err_w.print(
                    "error: 'ghr {s}' accepts a single spec (got '{s}' and '{s}')\n",
                    .{ @tagName(kind), spec.?, arg },
                );
                try err_w.flush();
                std.process.exit(1);
            }
            spec = arg;
        }
    }

    const spec_str = spec orelse {
        try err_w.print("error: 'ghr {s}' requires <id> or a bare executable name\n", .{@tagName(kind)});
        try err_w.flush();
        std.process.exit(1);
    };
    if (force_path and force_id) {
        try err_w.print("error: '--id' and '--path' are mutually exclusive\n", .{});
        try err_w.flush();
        std.process.exit(1);
    }

    const result = switch (kind) {
        .link => link.cmdLinkAuto(allocator, io, environ, spec_str, filters.items, force_path, force_id, w, err_w),
        .unlink => link.cmdUnlinkAuto(allocator, io, environ, spec_str, filters.items, force_path, force_id, w, err_w),
    };
    result catch |err| switch (err) {
        link.LinkCmdError.LinkStepFailed => std.process.exit(1),
        else => return err,
    };
}

fn printLinkUsage(w: *Writer) !void {
    try w.print(
        \\ghr link - link Windows-side bins or PATH executables into WSL
        \\
        \\USAGE:
        \\    ghr link <id> [--bin <name>] [--bin <name> ...]
        \\    ghr link [--path] <name>                     (e.g. 'ghr link git')
        \\
        \\With <id>, reads the exact Windows-side install from ghr's inventory
        \\and creates entries in ghr's bin directory for the commands owned by
        \\that ID: Linux symlinks for `.exe` binaries (via `/mnt/c/...`, run
        \\directly by WSL interop) and `cmd.exe` bash wrappers for `.cmd`
        \\archive commands.
        \\
        \\Without `--bin`, links every bin advertised by the Windows
        \\install and removes any previously-linked bins that no longer
        \\exist (the command is a reconciler).
        \\
        \\With one or more `--bin <name>` filters, only the named bins
        \\are touched; other previously-linked entries are left alone.
        \\
        \\When a one-segment name is not an installed ID, it retains the
        \\historical Windows `%PATH%` lookup. Use `--path` to force this mode
        \\when an installed ID has the same name. It resolves via `where.exe`
        \\and `wslpath -u`, then creates an entry in ghr's bin directory:
        \\  * `.exe` / `.com` targets  → symlink (WSL interop direct-executes)
        \\  * `.cmd` / `.bat` targets  → bash wrapper invoking cmd.exe
        \\`.ps1` and other extensions are rejected. `--bin` is not
        \\supported with the bare form.
        \\
        \\Requires WSL_INTEROP to be set (i.e., running in WSL).
        \\
        \\Environment:
        \\    GHR_WIN_TOOLS_DIR    Override Windows tools dir discovery.
        \\                         Accepts either a WSL path
        \\                         (e.g. /mnt/c/Users/x/AppData/Roaming/ghr/data/tools)
        \\                         or a Windows path (e.g. C:\Users\x\AppData\Roaming\ghr\data\tools).
        \\
        \\EXAMPLES:
        \\    ghr link AzureAD/microsoft-authentication-cli
        \\    ghr link zigb
        \\    ghr link zigb --bin zigb
        \\    ghr link git
        \\    ghr link --path az
        \\
        \\OPTIONS:
        \\    --id        Force install-ID mode for an ambiguous one-segment name
        \\    --path      Force Windows PATH executable mode
        \\    -h, --help  Show this help
        \\
    , .{});
}

fn printUnlinkUsage(w: *Writer) !void {
    try w.print(
        \\ghr unlink - remove WSL links and wrappers created by 'ghr link'
        \\
        \\USAGE:
        \\    ghr unlink <id> [--bin <name> ...]
        \\    ghr unlink [--path] <name>                   (bare executable form)
        \\
        \\With <id>, removes every symlink or wrapper recorded for that exact
        \\install ID. Verifies each symlink target or wrapper digest still
        \\matches the ID manifest before deleting, so a user-edited entry is
        \\never clobbered.
        \\
        \\With `--bin <name>` filters, only the named entries are
        \\removed.
        \\
        \\When a one-segment name has no install ID state, removes the bare
        \\Windows PATH entry created by `ghr link <name>`. Use `--path` to
        \\force bare mode. `--bin` is not supported with the bare form.
        \\
        \\Requires WSL_INTEROP to be set (i.e., running in WSL).
        \\
        \\OPTIONS:
        \\    --id        Force install-ID mode for an ambiguous one-segment name
        \\    --path      Force Windows PATH executable mode
        \\    -h, --help  Show this help
        \\
    , .{});
}

fn printPathUsage(w: *Writer) !void {
    try w.print(
        \\ghr path - Show ghr directories and manage PATH
        \\
        \\USAGE:
        \\    ghr path <SUBCOMMAND> [OPTIONS]
        \\
        \\SUBCOMMANDS:
        \\    add [--dry-run]      Add ghr's bin dir to your user PATH
        \\    bin                  Print the bin directory
        \\    tools                Print the tool storage directory
        \\    cache                Print the cache directory
        \\
        \\OPTIONS:
        \\    -h, --help           Show this help
        \\
    , .{});
}

fn printPathAddUsage(w: *Writer) !void {
    try w.print(
        \\ghr path add - add ghr's bin directory to your user PATH
        \\
        \\USAGE:
        \\    ghr path add [--dry-run]
        \\
        \\OPTIONS:
        \\    --dry-run   Print the change without modifying shell configuration
        \\    -h, --help  Show this help
        \\
    , .{});
}

fn printPathDirectoryUsage(w: *Writer, subcommand: []const u8, description: []const u8) !void {
    try w.print(
        \\ghr path {s} - {s}
        \\
        \\USAGE:
        \\    ghr path {s}
        \\
        \\OPTIONS:
        \\    -h, --help  Show this help
        \\
    , .{ subcommand, description, subcommand });
}

fn printListUsage(w: *Writer) !void {
    try w.print(
        \\ghr list - List installed tools
        \\
        \\USAGE:
        \\    ghr list [--ids | --tags | --install | --full | --json]
        \\
        \\By default, print one shell-ready `ghr install` command per unit,
        \\with POSIX-shell quoting and stored --bin filters when configured.
        \\Use --tags for raw arguments or --ids for bare canonical ids.
        \\Use --full for a human report, not pasteable install arguments:
        \\each line names the id, whether the unit is v1 (legacy) or v2,
        \\its status, its source and tag, and the commands it publishes.
        \\
        \\Conflicting, corrupt, and unsupported units are reported on stderr
        \\in default/--ids/--tags/--install output or included in --full/--json.
        \\The command exits non-zero when any unit is not healthy.
        \\
        \\OPTIONS:
        \\    --ids       Print one healthy canonical install id per line
        \\    --tags      Print raw install arguments without a command prefix,
        \\                quoting, or --bin filters, including
        \\                the installed tag, selector, query, and verification options
        \\    --install   Print shell-ready `ghr install` commands (default),
        \\                with quoting and stored --bin filters when configured
        \\    --full      Print the detailed human report
        \\    --json      Print deterministic records, including the reproducible
        \\                install definition (source intent plus configuration)
        \\                for v2 units; legacy v1 units report a null definition
        \\    -h, --help  Show this help
        \\
        \\Raw --tags output is not shell-escaped; use --install for shell commands.
        \\Lists are alphabetical, ignoring ASCII case: --tags/--install by
        \\displayed source, and --ids/--full/--json by canonical install id.
        \\Legacy/incomplete definitions use recorded information best-effort,
        \\without warnings. Direct URLs stay unchanged; tags and URLs cannot
        \\guarantee immutable release contents.
        \\
        \\`--ids`, `--tags`, `--install`, `--full`, and `--json` are mutually exclusive.
        \\
    , .{});
}

fn printInstallUsage(w: *Writer) !void {
    try w.print(
        \\ghr install - install one or more tools by install id
        \\
        \\USAGE:
        \\    ghr install <source> ["?<query>"] [<minisign-pubkey>] [...] [options]
        \\
        \\Each <source> is one of:
        \\    owner/repo[@tag]              Install the default tool for this platform
        \\    owner/repo/tool[@tag]         Install one tool's build for this platform
        \\    owner/repo/file[@tag]         Install a specific asset by name
        \\    https://github.com/.../download/<tag>/<file>
        \\                                  A GitHub release download URL
        \\    https://<host>/<path>/<file>  A direct URL; requires an explicit id
        \\
        \\The default is the tool named after the repository, whether it is a wasm
        \\tool or a native build. If no tool has that name, or it is uncertain which
        \\build to use, the default is every wasm tool, or without any, the best
        \\asset for this platform.
        \\
        \\If only other platforms have builds of the tool named after the repository,
        \\the install fails and lists them. A release without wasm tools can still
        \\install its best asset for this platform when that begins with the
        \\repository's name as a whole word.
        \\
        \\An install id is the stable name used by list and uninstall. GitHub
        \\sources derive `lowercase(owner)/lowercase(repo)`, plus `/<tool>` for a
        \\tool selected by name; a direct URL has no repository identity and must
        \\set one explicitly.
        \\
        \\An optional quoted query token configures the source it follows:
        \\    "?id=<id>"                    Explicit stable install id
        \\    "?alias=<from>:<to>"          Publish command <from> as <to> (repeatable)
        \\    "?minisign=<pubkey>"          Minisign key required for this source
        \\Pairs split at their first `=`, are percent-decoded, and `+` stays a
        \\literal plus. An id never renames a command by itself.
        \\
        \\An optional bare minisign public key (56-char base64, starts with `RW`
        \\or `RU`) immediately after a source attaches to that source only and
        \\overrides `--minisign` for it. Otherwise the global `--minisign
        \\<pubkey>` default applies to every source that has no key.
        \\
        \\Installing an id that already exists replaces it transactionally: the
        \\new unit and its complete command set appear together, or the previous
        \\install is restored. Commands owned by another id, and bin entries ghr
        \\does not manage, are reported before anything is changed.
        \\
        \\OPTIONS:
        \\    -h, --hostname <host>   GitHub hostname (overrides GH_HOST; default: github.com)
        \\    --bin <name>            Publish and record only this discovered command
        \\                            (repeatable, applied before aliases); requires
        \\                            exactly one source and is not supported for wasm
        \\    --debug                 Show diagnostic output for debugging
        \\    --no-auth               Skip GitHub authentication
        \\    --skip-verify           Skip every verification step (checksum, minisign, sigstore, attestation, authenticode)
        \\    --skip-checksum         Skip checksum verification (GitHub asset digest + .sha256/.sha512 sidecar)
        \\    --skip-minisign         Skip just the minisign verification step
        \\    --skip-sigstore         Skip just the published .sigstore.json sidecar verification step
        \\    --skip-attestation      Skip just the GitHub-native artifact attestation verification step
        \\    --skip-authenticode     Skip just the Authenticode (Windows PE) verification step
        \\    --minisign <pubkey>     Default minisign key, applied to sources without a key;
        \\                            <pubkey> is a base64 minisign public key string
        \\    --keep-going            Continue past per-source resolution failures; the
        \\                            surviving sources are still planned together and
        \\                            the command exits non-zero with a summary
        \\    --print-cache-key       Print a normalized state/cache fingerprint and exit
        \\                            without network or filesystem access
        \\    --single-request        With --print-cache-key, require exactly one request
        \\    --help                  Show this help
        \\
        \\A direct URL publishes no GitHub digest, sigstore sidecar, or
        \\attestation, so those steps report that they cannot run instead of
        \\claiming success. With `--minisign`, a direct URL is verified against
        \\the sibling `<url>.minisig`.
        \\
        \\EXAMPLES:
        \\    ghr install burntsushi/ripgrep@15.1.0
        \\    ghr install wazig-dev/wazig
        \\    ghr install wazig-dev/wazig/wazigl@v1.0.0-beta.1
        \\    ghr install azuread/microsoft-authentication-cli --bin azureauth
        \\    ghr install burntsushi/ripgrep@15.1.0 sharkdp/fd@v10.2.0
        \\    ghr install jedisct1/minisign@0.12 RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3
        \\    ghr install cataggar/zig@zigb-0.16.1 "?id=zigb&alias=zig:zigb"
        \\
    , .{});
}

fn printUninstallUsage(w: *Writer) !void {
    try w.print(
        \\ghr uninstall - remove one or more installed units by id
        \\
        \\USAGE:
        \\    ghr uninstall <id> [<id> ...]
        \\
        \\Each <id> is a canonical install id, not a source spec or a path. GitHub
        \\installs derive `owner/repo`, so existing `ghr uninstall owner/repo`
        \\and `ghr uninstall owner/repo/<wasm-stem>` commands keep working.
        \\
        \\Exactly the named ids are removed: their commands, their app bundles, and
        \\their unit directories. Prefixes are not recursive, so removing
        \\`owner/repo` leaves `owner/repo/<module>` installed. Missing, conflicting,
        \\corrupt, and unsupported state is reported instead of guessed at.
        \\
        \\OPTIONS:
        \\    -h, --help  Show this help
        \\
    , .{});
}

fn printVersionUsage(w: *Writer) !void {
    try w.print(
        \\ghr version - print the ghr version
        \\
        \\USAGE:
        \\    ghr version [--target]
        \\
        \\OPTIONS:
        \\    --target     Print the build OS, architecture, and ABI
        \\    -h, --help  Show this help
        \\
    , .{});
}

/// Output shape for `ghr list`. The forms are deliberately distinct:
/// the default (also `--install`) is shell-ready install commands, `--tags` is raw
/// tagged arguments, `--ids` is a bare identity list, `--full` is a human report,
/// and `--json` is a machine-readable record set.
const ListFormat = enum { human, ids, tags, install, json };

/// List installed units from the inventory reader. Returns true when any record
/// is not healthy, so the caller can exit non-zero instead of silently
/// presenting damaged state as installable.
fn cmdList(
    allocator: std.mem.Allocator,
    environ: *const std.process.Environ.Map,
    io: Io,
    w: *Writer,
    err_w: *Writer,
    format: ListFormat,
) !bool {
    const d = try Dirs.detect(allocator, environ);
    defer d.deinit();

    var inventory = install_state.scan(allocator, io, d.tools, .{}) catch |err| {
        try err_w.print("error: failed to read install state under '{s}': {t}\n", .{ d.tools, err });
        return true;
    };
    defer inventory.deinit(allocator);

    var damaged = false;
    for (inventory.records) |rec| {
        if (rec.status != .ok) damaged = true;
    }

    switch (format) {
        .ids => try printListIds(inventory, w, err_w),
        .tags, .install => if (try printListArguments(allocator, inventory, w, err_w, format)) {
            damaged = true;
        },
        .json => try printListJson(inventory, w),
        .human => try printListHuman(inventory, w),
    }
    return damaged;
}

fn unitKindLabel(kind: install_state.UnitKind) []const u8 {
    return switch (kind) {
        .v1_repo => "v1",
        .v1_wasm => "v1-wasm",
        .v2 => "v2",
        .unknown => "unknown",
    };
}

fn printListHuman(inventory: install_state.Inventory, w: *Writer) !void {
    if (inventory.records.len == 0) {
        try w.print("No tools installed.\n", .{});
        return;
    }
    // Stated explicitly so a line is never mistaken for pasteable install
    // arguments: an id can carry aliases, a selector, and configuration that a
    // plain slug cannot express.
    try w.print("installed units (report, not install arguments):\n", .{});
    for (inventory.records) |rec| {
        const id = rec.id orelse "<unknown id>";
        try w.print("  {s}  [{s}] {t}", .{ id, unitKindLabel(rec.kind), rec.status });
        if (rec.status != .ok) try w.print(" ({t})", .{rec.reason});
        if (rec.source) |src| {
            switch (src.kind) {
                .github => try w.print("  source: github:{s}/{s}", .{
                    src.owner orelse "?",
                    src.repo orelse "?",
                }),
                .generic_url => try w.print("  source: url:{s}", .{src.url orelse "?"}),
            }
        } else if (rec.kind == .v1_repo or rec.kind == .v1_wasm) {
            try w.print("  source: legacy:{s}", .{rec.path});
        }
        const tag: ?[]const u8 = if (rec.resolved) |r| r.tag orelse rec.tag else rec.tag;
        if (tag) |t| {
            if (t.len > 0) try w.print("  tag: {s}", .{t});
        }
        if (rec.commands.len > 0) {
            try w.print("  commands:", .{});
            for (rec.commands) |cmd| try w.print(" {s}", .{cmd.name});
        }
        try w.print("\n", .{});
    }
    try w.print("\nrun 'ghr list --ids' for bare ids, 'ghr list --install' for install commands, or 'ghr list --json' for definitions\n", .{});
}

fn printListIds(inventory: install_state.Inventory, w: *Writer, err_w: *Writer) !void {
    for (inventory.records) |rec| {
        if (rec.status != .ok) continue;
        const id = rec.id orelse continue;
        try w.print("{s}\n", .{id});
    }
    try printListErrors(inventory, err_w);
}

fn printListErrors(inventory: install_state.Inventory, err_w: *Writer) !void {
    for (inventory.records) |rec| {
        if (rec.status == .ok) continue;
        try err_w.print("error: {s}: {t} ({t}) at {s}\n", .{
            rec.id orelse "<unknown id>",
            rec.status,
            rec.reason,
            rec.path,
        });
    }
}

const ListArgumentLine = struct {
    id: []const u8, // Borrowed from the inventory.
    source: []u8,
    text: []u8,

    fn deinit(self: ListArgumentLine, allocator: std.mem.Allocator) void {
        allocator.free(self.source);
        allocator.free(self.text);
    }
};

fn listArgumentLessThan(_: void, a: ListArgumentLine, b: ListArgumentLine) bool {
    switch (std.ascii.orderIgnoreCase(a.source, b.source)) {
        .lt => return true,
        .gt => return false,
        .eq => {},
    }
    switch (std.mem.order(u8, a.id, b.id)) {
        .lt => return true,
        .gt => return false,
        .eq => return std.mem.lessThan(u8, a.text, b.text),
    }
}

fn printListArguments(allocator: std.mem.Allocator, inventory: install_state.Inventory, w: *Writer, err_w: *Writer, format: ListFormat) !bool {
    var lines: std.ArrayListUnmanaged(ListArgumentLine) = .empty;
    defer {
        for (lines.items) |line| line.deinit(allocator);
        lines.deinit(allocator);
    }
    var failed = false;
    for (inventory.records) |rec| {
        if (rec.status != .ok) continue;
        const line = renderListArguments(allocator, rec, format) catch |err| switch (err) {
            error.UnrepresentableInstallSource, error.UnrepresentableInstallId, error.UnsupportedVerificationPolicy => {
                try err_w.print("error: {s}: cannot format install arguments ({t})\n", .{ rec.id orelse "<unknown id>", err });
                failed = true;
                continue;
            },
            else => return err,
        };
        errdefer line.deinit(allocator);
        try lines.append(allocator, line);
    }
    std.mem.sort(ListArgumentLine, lines.items, {}, listArgumentLessThan);
    for (lines.items) |line| try w.writeAll(line.text);
    try printListErrors(inventory, err_w);
    return failed;
}

fn hasWasmCommand(rec: install_state.InventoryRecord) bool {
    if (rec.kind == .v1_wasm) return true;
    for (rec.commands) |cmd| {
        if (cmd.kind) |k| {
            if (std.mem.eql(u8, k, "wasm")) return true;
        }
        if (install_state.isWasmTarget(cmd.relative_target)) return true;
    }
    return false;
}

fn renderListArguments(allocator: std.mem.Allocator, rec: install_state.InventoryRecord, format: ListFormat) !ListArgumentLine {
    const id = rec.id orelse return error.UnrepresentableInstallId;
    var request_id = id;
    var src = rec.source orelse blk: {
        const slash = std.mem.indexOfScalar(u8, request_id, '/') orelse return error.UnrepresentableInstallSource;
        const repo_end = std.mem.indexOfScalarPos(u8, request_id, slash + 1, '/') orelse request_id.len;
        break :blk install_state.OwnedSource{
            .kind = .github,
            .owner = request_id[0..slash],
            .repo = request_id[slash + 1 .. repo_end],
            .tag = rec.tag,
            .asset_selector = if (rec.kind == .v1_wasm) rec.asset else null,
        };
    };
    const is_wasm_unit = hasWasmCommand(rec);
    if (src.kind == .github and src.asset_selector == null) {
        if (rec.resolved) |resolved| {
            if (resolved.asset) |asset| {
                if (release_mod.isWasmAssetName(asset) or is_wasm_unit) src.asset_selector = asset;
            }
        }
    }
    const cfg = rec.config orelse install_state.OwnedConfig{ .minisign = rec.minisign };
    var policy: VerificationPolicy = .{};
    if (cfg.verification_policy_json) |json| {
        // Best-effort output retains only policy gates with CLI equivalents.
        var parsed = std.json.parseFromSlice(VerificationPolicy, allocator, json, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
            error.UnexpectedToken => return error.UnsupportedVerificationPolicy,
            else => return err,
        };
        defer parsed.deinit();
        policy = parsed.value;
    } else if (rec.verified orelse if (rec.verification) |v| v.result else null) |result| {
        policy.skip_verify = eql(result, "skipped");
    }

    var source: Io.Writer.Allocating = .init(allocator);
    defer source.deinit();
    var query: Io.Writer.Allocating = .init(allocator);
    defer query.deinit();
    switch (src.kind) {
        .github => {
            const owner = src.owner orelse return error.UnrepresentableInstallSource;
            const repo = src.repo orelse return error.UnrepresentableInstallSource;
            const repo_id = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ owner, repo });
            defer allocator.free(repo_id);
            const tag = if (rec.resolved) |resolved| resolved.tag orelse src.tag else src.tag;
            if (src.asset_selector) |selector| {
                const raw_stem = if (is_wasm_unit)
                    release_mod.wasmBundleStem(selector)
                else
                    release_mod.wasmAssetStem(selector);
                if (raw_stem) |s| {
                    // A wasm install appends its asset stem to the request ID.
                    const stem = try install_request.canonicalizeId(allocator, s);
                    defer allocator.free(stem);
                    if (request_id.len <= stem.len + 1 or
                        !std.mem.endsWith(u8, request_id, stem) or
                        request_id[request_id.len - stem.len - 1] != '/')
                        return error.UnrepresentableInstallId;
                    request_id = request_id[0 .. request_id.len - stem.len - 1];
                }
            }
            const selector_needs_url = if (src.asset_selector) |selector|
                std.mem.indexOfAny(u8, selector, "@?") != null
            else
                false;
            // The ID a fresh install of this source would derive.
            const tool_id: ?[]const u8 = tool_id: {
                if (is_wasm_unit or selector_needs_url) break :tool_id null;
                const selector = src.asset_selector orelse break :tool_id null;
                const asset = (if (rec.resolved) |resolved| resolved.asset else null) orelse break :tool_id null;
                break :tool_id install_request.deriveToolId(allocator, repo_id, repo, selector, asset) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    // Such a tool is only installed with an explicit ID.
                    error.InvalidToolId => try allocator.dupe(u8, ""),
                };
            };
            defer if (tool_id) |value| allocator.free(value);
            if (!std.ascii.eqlIgnoreCase(request_id, tool_id orelse repo_id)) {
                try beginInstallQueryPair(&query, "id");
                try writePercentEncoded(&query.writer, request_id, "/:+=");
            }
            if (selector_needs_url) {
                const pinned_tag = tag orelse return error.UnrepresentableInstallSource;
                try source.writer.print("https://github.com/{s}/{s}/releases/download/", .{ owner, repo });
                try writePercentEncoded(&source.writer, pinned_tag, "");
                try source.writer.writeByte('/');
                try writePercentEncoded(&source.writer, src.asset_selector.?, "");
            } else {
                try source.writer.writeAll(repo_id);
                if (src.asset_selector) |selector| {
                    if (selector.len > 0) try source.writer.print("/{s}", .{selector});
                }
                if (tag) |value| {
                    if (value.len > 0) try source.writer.print("@{s}", .{value});
                }
            }
        },
        .generic_url => {
            try source.writer.writeAll(src.url orelse return error.UnrepresentableInstallSource);
            try beginInstallQueryPair(&query, "id");
            try writePercentEncoded(&query.writer, request_id, "/:+=");
        },
    }
    for (cfg.aliases) |alias| {
        try beginInstallQueryPair(&query, "alias");
        try writePercentEncoded(&query.writer, alias.from, "/:+=");
        try query.writer.writeByte(':');
        try writePercentEncoded(&query.writer, alias.to, "/:+=");
    }
    const minisign_key = cfg.minisign orelse rec.minisign orelse
        if (rec.verification) |verification| verification.minisign else null;
    if (minisign_key) |key| {
        if (minisign.looksLikePubKey(key)) {
            try beginInstallQueryPair(&query, "minisign");
            try writePercentEncoded(&query.writer, key, "/:+=");
        }
    }
    var line: Io.Writer.Allocating = .init(allocator);
    defer line.deinit();
    const w = &line.writer;
    if (format == .install) try w.writeAll("ghr install ");
    try writeListArgument(w, source.written(), format);
    if (query.written().len > 0) {
        try w.writeByte(' ');
        try writeListArgument(w, query.written(), format);
    }
    if (format == .install) {
        if (cfg.selected_commands) |commands| {
            for (commands) |command| {
                try w.writeAll(" --bin ");
                try writeListArgument(w, command, format);
            }
        }
    }
    inline for (@typeInfo(VerificationPolicy).@"struct".field_names) |name| {
        if (@field(policy, name)) {
            try w.writeAll(" --");
            for (name) |c| try w.writeByte(if (c == '_') '-' else c);
        }
    }
    try w.writeByte('\n');

    const sort_source = try allocator.dupe(u8, source.written());
    errdefer allocator.free(sort_source);
    var text = line.toArrayList();
    defer text.deinit(allocator);
    return .{ .id = id, .source = sort_source, .text = try text.toOwnedSlice(allocator) };
}

fn beginInstallQueryPair(query: *Io.Writer.Allocating, name: []const u8) !void {
    try query.writer.writeByte(if (query.written().len == 0) '?' else '&');
    try query.writer.print("{s}=", .{name});
}

fn writePercentEncoded(w: *Writer, value: []const u8, extra_safe: []const u8) !void {
    const hex = "0123456789ABCDEF";
    for (value) |c| {
        if (std.ascii.isAlphanumeric(c) or std.mem.indexOfScalar(u8, "-._~", c) != null or
            std.mem.indexOfScalar(u8, extra_safe, c) != null)
        {
            try w.writeByte(c);
        } else {
            try w.writeAll(&.{ '%', hex[c >> 4], hex[c & 15] });
        }
    }
}

fn writeListArgument(w: *Writer, value: []const u8, format: ListFormat) !void {
    var quote = value.len == 0;
    for (value) |c| {
        if (c < 32 or c == 127) return error.UnrepresentableInstallSource;
        if (!std.ascii.isAlphanumeric(c) and std.mem.indexOfScalar(u8, "-_./@:+=%", c) == null) quote = true;
    }
    if (format == .tags or !quote) return w.writeAll(value);
    try w.writeByte('"');
    for (value) |c| {
        if (std.mem.indexOfScalar(u8, "\"\\$`", c) != null) try w.writeByte('\\');
        try w.writeByte(c);
    }
    try w.writeByte('"');
}

fn writeJsonString(w: *Writer, s: []const u8) !void {
    try w.writeAll("\"");
    for (s) |c| {
        switch (c) {
            '"' => try w.writeAll("\\\""),
            '\\' => try w.writeAll("\\\\"),
            '\n' => try w.writeAll("\\n"),
            '\r' => try w.writeAll("\\r"),
            '\t' => try w.writeAll("\\t"),
            else => {
                if (c < 0x20 or c == 0x7f) {
                    try w.print("\\u{x:0>4}", .{c});
                } else {
                    try w.writeByte(c);
                }
            },
        }
    }
    try w.writeAll("\"");
}

fn writeJsonOptString(w: *Writer, value: ?[]const u8) !void {
    if (value) |v| {
        try writeJsonString(w, v);
    } else {
        try w.writeAll("null");
    }
}

/// Deterministic machine-readable records. `definition` is the reproducible
/// install definition: durable SOURCE INTENT plus effective configuration,
/// never a resolved URL. A v1 record is explicitly legacy and its definition is
/// null, because v1 metadata does not record the intent needed to rebuild one.
fn printListJson(inventory: install_state.Inventory, w: *Writer) !void {
    try w.print("{{\"schema\":1,\"form\":\"install-records\",\"units\":[", .{});
    for (inventory.records, 0..) |rec, i| {
        if (i > 0) try w.writeAll(",");
        try w.writeAll("{\"id\":");
        try writeJsonOptString(w, rec.id);
        try w.print(",\"kind\":\"{s}\",\"status\":\"{t}\",\"reason\":\"{t}\",\"legacy\":{},\"path\":", .{
            unitKindLabel(rec.kind),
            rec.status,
            rec.reason,
            rec.kind == .v1_repo or rec.kind == .v1_wasm,
        });
        try writeJsonString(w, rec.path);

        try w.writeAll(",\"definition\":");
        if (rec.source) |src| {
            try w.writeAll("{\"source\":{\"kind\":");
            try writeJsonString(w, switch (src.kind) {
                .github => "github",
                .generic_url => "generic_url",
            });
            try w.writeAll(",\"owner\":");
            try writeJsonOptString(w, src.owner);
            try w.writeAll(",\"repo\":");
            try writeJsonOptString(w, src.repo);
            try w.writeAll(",\"tag\":");
            try writeJsonOptString(w, src.tag);
            try w.writeAll(",\"asset_selector\":");
            try writeJsonOptString(w, src.asset_selector);
            try w.writeAll(",\"url\":");
            try writeJsonOptString(w, src.url);
            try w.writeAll("},\"config\":{\"aliases\":[");
            if (rec.config) |cfg| {
                for (cfg.aliases, 0..) |alias, ai| {
                    if (ai > 0) try w.writeAll(",");
                    try w.writeAll("{\"from\":");
                    try writeJsonString(w, alias.from);
                    try w.writeAll(",\"to\":");
                    try writeJsonString(w, alias.to);
                    try w.writeAll("}");
                }
            }
            try w.writeAll("],\"selected_commands\":");
            if (rec.config) |cfg| {
                if (cfg.selected_commands) |sel| {
                    try w.writeAll("[");
                    for (sel, 0..) |c, si| {
                        if (si > 0) try w.writeAll(",");
                        try writeJsonString(w, c);
                    }
                    try w.writeAll("]");
                } else try w.writeAll("null");
            } else try w.writeAll("null");
            try w.writeAll(",\"minisign\":");
            if (rec.config) |cfg| {
                try writeJsonOptString(w, cfg.minisign);
            } else try w.writeAll("null");
            try w.writeAll("}}");
        } else {
            try w.writeAll("null");
        }

        try w.writeAll(",\"resolved\":");
        if (rec.resolved) |res| {
            try w.writeAll("{\"tag\":");
            try writeJsonOptString(w, res.tag);
            try w.writeAll(",\"asset\":");
            try writeJsonOptString(w, res.asset);
            try w.writeAll(",\"api_asset_id\":");
            if (res.api_asset_id) |id| {
                try w.print("{d}", .{id});
            } else try w.writeAll("null");
            try w.writeAll(",\"download_url\":");
            try writeJsonOptString(w, res.download_url);
            try w.writeAll("}");
        } else {
            try w.writeAll("{\"tag\":");
            try writeJsonOptString(w, rec.tag);
            try w.writeAll(",\"asset\":");
            try writeJsonOptString(w, rec.asset);
            try w.writeAll(",\"api_asset_id\":null,\"download_url\":null}");
        }

        try w.writeAll(",\"commands\":[");
        for (rec.commands, 0..) |cmd, ci| {
            if (ci > 0) try w.writeAll(",");
            try w.writeAll("{\"name\":");
            try writeJsonString(w, cmd.name);
            try w.writeAll(",\"relative_target\":");
            try writeJsonString(w, cmd.relative_target);
            try w.writeAll(",\"kind\":");
            try writeJsonOptString(w, cmd.kind);
            try w.writeAll("}");
        }
        try w.writeAll("],\"apps\":[");
        for (rec.apps, 0..) |app, ai| {
            if (ai > 0) try w.writeAll(",");
            try writeJsonString(w, app);
        }
        try w.writeAll("],\"verified\":");
        if (rec.verification) |v| {
            try writeJsonOptString(w, v.result);
        } else {
            try writeJsonOptString(w, rec.verified);
        }
        try w.writeAll("}");
    }
    try w.print("]}}\n", .{});
}

// ---------------------------------------------------------------------------
// `ghr list` output tests
// ---------------------------------------------------------------------------

const t_list_alloc = std.testing.allocator;

fn tListRender(
    records: []install_state.InventoryRecord,
    format: ListFormat,
) ![]u8 {
    var out: Io.Writer.Allocating = .init(t_list_alloc);
    errdefer out.deinit();
    var errs: Io.Writer.Allocating = .init(t_list_alloc);
    defer errs.deinit();
    const inventory: install_state.Inventory = .{ .records = records };
    switch (format) {
        .human => try printListHuman(inventory, &out.writer),
        .ids => try printListIds(inventory, &out.writer, &errs.writer),
        .tags, .install => _ = try printListArguments(t_list_alloc, inventory, &out.writer, &errs.writer, format),
        .json => try printListJson(inventory, &out.writer),
    }
    var list = out.toArrayList();
    return list.toOwnedSlice(t_list_alloc);
}

fn tListRenderWithErr(records: []install_state.InventoryRecord, format: ListFormat) !struct { out: []u8, err: []u8, failed: bool } {
    var out: Io.Writer.Allocating = .init(t_list_alloc);
    errdefer out.deinit();
    var errs: Io.Writer.Allocating = .init(t_list_alloc);
    errdefer errs.deinit();
    const inventory: install_state.Inventory = .{ .records = records };
    var failed = false;
    for (records) |rec| {
        if (rec.status != .ok) failed = true;
    }
    switch (format) {
        .ids => try printListIds(inventory, &out.writer, &errs.writer),
        .tags, .install => failed = try printListArguments(t_list_alloc, inventory, &out.writer, &errs.writer, format) or failed,
        else => unreachable,
    }
    var out_list = out.toArrayList();
    var err_list = errs.toArrayList();
    return .{
        .out = try out_list.toOwnedSlice(t_list_alloc),
        .err = try err_list.toOwnedSlice(t_list_alloc),
        .failed = failed,
    };
}

fn tV2Record() install_state.InventoryRecord {
    return .{
        .kind = .v2,
        .status = .ok,
        .reason = .none,
        .path = "_v2/units/u-zigb/_unit",
        .id = "zigb",
        .source = .{
            .kind = .github,
            .owner = "cataggar",
            .repo = "zig",
            .tag = "zigb-0.16.1",
        },
        .config = .{ .aliases = &.{}, .selected_commands = null, .minisign = null },
        .resolved = .{ .tag = "zigb-0.16.1", .asset = "zig.tar.xz", .api_asset_id = 7 },
        .verification = .{ .result = "checksum" },
    };
}

fn tV1Record() install_state.InventoryRecord {
    return .{
        .kind = .v1_repo,
        .status = .ok,
        .reason = .none,
        .path = "burntsushi/ripgrep",
        .id = "burntsushi/ripgrep",
        .tag = "14.1.0",
    };
}

test "list human output identifies id, kind, status, source, and commands" {
    var commands = [_]install_state.OwnedCommand{
        .{ .name = "zigb", .source_name = "zig", .relative_target = "bin/zig", .kind = "native" },
    };
    var v2 = tV2Record();
    v2.commands = &commands;
    var records = [_]install_state.InventoryRecord{v2};

    const text = try tListRender(&records, .human);
    defer t_list_alloc.free(text);
    try std.testing.expect(std.mem.indexOf(u8, text, "zigb") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "[v2]") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "ok") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "github:cataggar/zig") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "commands: zigb") != null);
    // The human report must not masquerade as pasteable install arguments.
    try std.testing.expect(std.mem.indexOf(u8, text, "report, not install arguments") != null);
}

test "list human output marks legacy units and non-ok state" {
    var broken: install_state.InventoryRecord = .{
        .kind = .v2,
        .status = .corrupt,
        .reason = .malformed_json,
        .path = "_v2/units/u-bad/_unit",
        .id = "bad",
    };
    var records = [_]install_state.InventoryRecord{ tV1Record(), broken };

    const text = try tListRender(&records, .human);
    defer t_list_alloc.free(text);
    try std.testing.expect(std.mem.indexOf(u8, text, "[v1]") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "legacy:burntsushi/ripgrep") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "corrupt") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "malformed_json") != null);
    _ = &broken;
}

test "list of empty inventory is unambiguous" {
    var records = [_]install_state.InventoryRecord{};
    const text = try tListRender(&records, .human);
    defer t_list_alloc.free(text);
    try std.testing.expectEqualStrings("No tools installed.\n", text);

    const ids = try tListRender(&records, .ids);
    defer t_list_alloc.free(ids);
    try std.testing.expectEqualStrings("", ids);

    const tags = try tListRender(&records, .tags);
    defer t_list_alloc.free(tags);
    try std.testing.expectEqualStrings("", tags);

    const commands = try tListRender(&records, .install);
    defer t_list_alloc.free(commands);
    try std.testing.expectEqualStrings("", commands);

    const json = try tListRender(&records, .json);
    defer t_list_alloc.free(json);
    try std.testing.expectEqualStrings("{\"schema\":1,\"form\":\"install-records\",\"units\":[]}\n", json);
}

test "list --ids prints healthy ids and reports damaged ones" {
    const broken: install_state.InventoryRecord = .{
        .kind = .v2,
        .status = .conflict,
        .reason = .duplicate_id,
        .path = "_v2/units/u-bad/_unit",
        .id = "bad",
    };
    var records = [_]install_state.InventoryRecord{ tV2Record(), broken, tV1Record() };

    const result = try tListRenderWithErr(&records, .ids);
    defer t_list_alloc.free(result.out);
    defer t_list_alloc.free(result.err);
    try std.testing.expectEqualStrings("zigb\nburntsushi/ripgrep\n", result.out);
    // A conflicted id must never appear in a list that invites mutation.
    try std.testing.expect(std.mem.indexOf(u8, result.out, "bad\n") == null);
    try std.testing.expect(std.mem.indexOf(u8, result.err, "conflict") != null);
    try std.testing.expect(std.mem.indexOf(u8, result.err, "duplicate_id") != null);
}

fn tParseTaggedRequest(text: []const u8) !install_request.ParsedRequests {
    const arguments = if (std.mem.startsWith(u8, text, "ghr install ")) text["ghr install ".len..] else text;
    const options = std.mem.indexOf(u8, arguments, " --") orelse arguments.len;
    const positional = std.mem.trim(u8, arguments[0..options], "\n");
    var tokens = std.mem.splitScalar(u8, positional, ' ');
    const source = std.mem.trim(u8, tokens.next().?, "\"");
    if (tokens.next()) |query| {
        return install_request.parse(t_list_alloc, &.{ source, std.mem.trim(u8, query, "\"") });
    }
    return install_request.parse(t_list_alloc, &.{source});
}

test "list argument formats alphabetize displayed sources ignoring case and shell quoting" {
    var zulu = tV2Record();
    zulu.id = "a/custom";
    zulu.source = .{ .kind = .github, .owner = "Zulu", .repo = "tool" };
    zulu.resolved.?.tag = "v1";
    var beta = zulu;
    beta.id = "b/custom";
    beta.source.?.owner = "Beta";
    var url = zulu;
    url.id = "c/url";
    url.source = .{ .kind = .generic_url, .url = "https://example.com/tool?version=1&variant=a" };
    var upper = zulu;
    upper.id = "d/custom";
    upper.source.?.owner = "Alpha";
    var lower = zulu;
    lower.id = "z/custom";
    lower.source.?.owner = "alpha";
    var records = [_]install_state.InventoryRecord{ zulu, beta, url, upper, lower };
    const cases = [_]struct { format: ListFormat, expected: []const u8 }{
        .{
            .format = .tags,
            .expected = "Alpha/tool@v1 ?id=d/custom\n" ++
                "alpha/tool@v1 ?id=z/custom\n" ++
                "Beta/tool@v1 ?id=b/custom\n" ++
                "https://example.com/tool?version=1&variant=a ?id=c/url\n" ++
                "Zulu/tool@v1 ?id=a/custom\n",
        },
        .{
            .format = .install,
            .expected = "ghr install Alpha/tool@v1 \"?id=d/custom\"\n" ++
                "ghr install alpha/tool@v1 \"?id=z/custom\"\n" ++
                "ghr install Beta/tool@v1 \"?id=b/custom\"\n" ++
                "ghr install \"https://example.com/tool?version=1&variant=a\" \"?id=c/url\"\n" ++
                "ghr install Zulu/tool@v1 \"?id=a/custom\"\n",
        },
    };
    for (cases) |case| {
        const text = try tListRender(&records, case.format);
        defer t_list_alloc.free(text);
        try std.testing.expectEqualStrings(case.expected, text);
    }
}

test "list --tags pins the resolved tag and omits a redundant id" {
    var rec = tV2Record();
    rec.id = "cataggar/zig";
    rec.source.?.tag = null;
    var records = [_]install_state.InventoryRecord{rec};
    const text = try tListRender(&records, .tags);
    defer t_list_alloc.free(text);
    try std.testing.expectEqualStrings("cataggar/zig@zigb-0.16.1\n", text);
    var parsed = try tParseTaggedRequest(text);
    defer parsed.deinit();
    try std.testing.expectEqualStrings(rec.id.?, parsed.items[0].id);
    try std.testing.expectEqualStrings(rec.resolved.?.tag.?, parsed.items[0].source.github_repo.tag.?);

    records[0].source.?.repo = "_zig";
    records[0].id = "tools/zig";
    const explicit = try tListRender(&records, .tags);
    defer t_list_alloc.free(explicit);
    try std.testing.expectEqualStrings("cataggar/_zig@zigb-0.16.1 ?id=tools/zig\n", explicit);
    var explicit_parsed = try tParseTaggedRequest(explicit);
    defer explicit_parsed.deinit();
    try std.testing.expectEqualStrings(records[0].id.?, explicit_parsed.items[0].id);
}

test "list argument formats distinguish raw tags from complete install commands" {
    var aliases = [_]install_state.OwnedAlias{
        .{ .from = "zig", .to = "zig-dev" },
        .{ .from = "zls", .to = "zls-dev" },
    };
    var selected = [_][]const u8{ "zig", "zls" };
    const key = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
    var rec = tV2Record();
    rec.id = "tools/zig-dev";
    rec.source.?.tag = "latest";
    rec.source.?.asset_selector = "zig-linux.tar.xz";
    rec.config = .{
        .aliases = &aliases,
        .selected_commands = &selected,
        .minisign = key,
        .verification_policy_json =
        \\{"skip_verify":false,"skip_checksum":true,"skip_minisign":false,"skip_sigstore":true,"skip_attestation":true,"skip_authenticode":true}
        ,
    };
    var records = [_]install_state.InventoryRecord{rec};
    const text = try tListRender(&records, .tags);
    defer t_list_alloc.free(text);
    try std.testing.expectEqualStrings(
        "cataggar/zig/zig-linux.tar.xz@zigb-0.16.1 ?id=tools/zig-dev&alias=zig:zig-dev&alias=zls:zls-dev&minisign=" ++
            key ++ " --skip-checksum --skip-sigstore --skip-attestation --skip-authenticode\n",
        text,
    );
    var parsed = try tParseTaggedRequest(text);
    defer parsed.deinit();
    try std.testing.expectEqualStrings(rec.id.?, parsed.items[0].id);
    try std.testing.expectEqualStrings("zig-linux.tar.xz", parsed.items[0].source.github_file.file);
    try std.testing.expectEqualStrings(key, parsed.items[0].config.minisign.?);
    try std.testing.expectEqual(@as(usize, 2), parsed.items[0].config.aliases.len);
    try std.testing.expectEqualStrings("zls-dev", parsed.items[0].config.aliases[1].published);

    const command = try tListRender(&records, .install);
    defer t_list_alloc.free(command);
    try std.testing.expectEqualStrings(
        "ghr install cataggar/zig/zig-linux.tar.xz@zigb-0.16.1 \"?id=tools/zig-dev&alias=zig:zig-dev&alias=zls:zls-dev&minisign=" ++
            key ++ "\" --bin zig --bin zls --skip-checksum --skip-sigstore --skip-attestation --skip-authenticode\n",
        command,
    );
    var installed = try tParseTaggedRequest(command);
    defer installed.deinit();
    try std.testing.expectEqualStrings(rec.id.?, installed.items[0].id);
    try std.testing.expectEqualStrings(key, installed.items[0].config.minisign.?);

    const json = try tListRender(&records, .json);
    defer t_list_alloc.free(json);
    var definition = try std.json.parseFromSlice(std.json.Value, t_list_alloc, json, .{});
    defer definition.deinit();
    const config = definition.value.object.get("units").?.array.items[0].object.get("definition").?.object.get("config").?.object;
    const selected_json = config.get("selected_commands").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), selected_json.len);
    try std.testing.expectEqualStrings("zig", selected_json[0].string);
    try std.testing.expectEqualStrings("zls", selected_json[1].string);
}

test "list --tags keeps direct URL intent and includes its required id" {
    const url = "https://example.com/tool.tar.xz?version=1&variant=a";
    var rec = tV2Record();
    rec.id = "example/tool";
    rec.source = .{ .kind = .generic_url, .url = url };
    rec.resolved = .{ .asset = "tool.tar.xz", .download_url = "https://cdn.example.com/tool.tar.xz" };
    var records = [_]install_state.InventoryRecord{rec};
    const text = try tListRender(&records, .tags);
    defer t_list_alloc.free(text);
    try std.testing.expectEqualStrings(url ++ " ?id=example/tool\n", text);
    var parsed = try tParseTaggedRequest(text);
    defer parsed.deinit();
    try std.testing.expectEqualStrings(url, parsed.items[0].source.generic_url);
    try std.testing.expectEqualStrings(rec.id.?, parsed.items[0].id);

    const command = try tListRender(&records, .install);
    defer t_list_alloc.free(command);
    try std.testing.expectEqualStrings("ghr install \"" ++ url ++ "\" \"?id=example/tool\"\n", command);
}

test "list --tags reproduces wasm parent IDs instead of appending the stem twice" {
    var aliases = [_]install_state.OwnedAlias{.{ .from = "mod", .to = "mod-dev" }};
    var rec = tV2Record();
    rec.id = "custom/root/mod";
    rec.source.?.asset_selector = "mod.wasm";
    rec.config.?.aliases = &aliases;
    var records = [_]install_state.InventoryRecord{rec};
    const text = try tListRender(&records, .tags);
    defer t_list_alloc.free(text);
    try std.testing.expectEqualStrings(
        "cataggar/zig/mod.wasm@zigb-0.16.1 ?id=custom/root&alias=mod:mod-dev\n",
        text,
    );
    var parsed = try tParseTaggedRequest(text);
    defer parsed.deinit();
    try std.testing.expectEqualStrings("custom/root", parsed.items[0].id);

    records[0].id = "cataggar/zig/mod";
    records[0].config.?.aliases = &.{};
    records[0].source.?.asset_selector = null;
    records[0].resolved.?.asset = "mod.wasm";
    const derived = try tListRender(&records, .tags);
    defer t_list_alloc.free(derived);
    try std.testing.expectEqualStrings("cataggar/zig/mod.wasm@zigb-0.16.1\n", derived);

    records[0].id = "cataggar/zig/mod";
    records[0].source.?.asset_selector = "mod.wasm.zst";
    records[0].resolved.?.asset = "mod.wasm.zst";
    const compressed = try tListRender(&records, .tags);
    defer t_list_alloc.free(compressed);
    try std.testing.expectEqualStrings("cataggar/zig/mod.wasm.zst@zigb-0.16.1\n", compressed);

    var wasm_cmds = [_]install_state.OwnedCommand{
        .{ .name = "wazig", .source_name = "wazig", .relative_target = "wazig.wasm", .kind = "wasm" },
    };
    records[0].id = "cataggar/zig/wazig";
    records[0].commands = &wasm_cmds;
    for ([_][]const u8{ "wazig.tar.zst", "wazig.tzst", "wazig.txz", "wazig.tgz", "wazig.TZST" }) |asset_name| {
        records[0].source.?.asset_selector = asset_name;
        records[0].resolved.?.asset = asset_name;
        const bundle = try tListRender(&records, .tags);
        defer t_list_alloc.free(bundle);
        const expected = try std.fmt.allocPrint(t_list_alloc, "cataggar/zig/{s}@zigb-0.16.1\n", .{asset_name});
        defer t_list_alloc.free(expected);
        try std.testing.expectEqualStrings(expected, bundle);
    }
}

test "list omits the id only when the selected tool would derive it" {
    var rec = tV2Record();
    rec.source.?.owner = "wazig-dev";
    rec.source.?.repo = "wazig";
    rec.resolved.?.tag = "v1.0.0-beta.1";
    const cases = [_]struct {
        id: []const u8,
        selector: []const u8,
        asset: []const u8 = "wazigl-aarch64-macos-1.0.0-beta.1.tar.zst",
        line: []const u8,
    }{
        .{
            .id = "wazig-dev/wazig/wazigl",
            .selector = "wazigl",
            .line = "wazig-dev/wazig/wazigl@v1.0.0-beta.1\n",
        },
        .{
            .id = "wazig-dev/wazig",
            .selector = "wazigl",
            .line = "wazig-dev/wazig/wazigl@v1.0.0-beta.1 ?id=wazig-dev/wazig\n",
        },
        .{
            .id = "wazig-dev/wazig",
            .selector = "wazigl-aarch64-macos",
            .line = "wazig-dev/wazig/wazigl-aarch64-macos@v1.0.0-beta.1\n",
        },
        .{
            .id = "wazig-dev/wazig/wazigl",
            .selector = "wazigl-aarch64-macos",
            .line = "wazig-dev/wazig/wazigl-aarch64-macos@v1.0.0-beta.1 ?id=wazig-dev/wazig/wazigl\n",
        },
        .{
            .id = "wazig-dev/wazig",
            .selector = "wazigl+x",
            .asset = "wazigl+x-aarch64-macos.zip",
            .line = "wazig-dev/wazig/wazigl+x@v1.0.0-beta.1 ?id=wazig-dev/wazig\n",
        },
    };
    for (cases) |case| {
        rec.id = case.id;
        rec.source.?.asset_selector = case.selector;
        rec.resolved.?.asset = case.asset;
        var records = [_]install_state.InventoryRecord{rec};
        const text = try tListRender(&records, .tags);
        defer t_list_alloc.free(text);
        try std.testing.expectEqualStrings(case.line, text);
    }
}

test "list --tags falls back to release URLs for selectors not supported by file specs" {
    var rec = tV2Record();
    rec.id = "cataggar/zig";
    rec.source.?.asset_selector = "tool@special?.tar.gz";
    rec.resolved.?.tag = "releases/v1";
    var records = [_]install_state.InventoryRecord{rec};
    const text = try tListRender(&records, .tags);
    defer t_list_alloc.free(text);
    try std.testing.expectEqualStrings(
        "https://github.com/cataggar/zig/releases/download/releases%2Fv1/tool%40special%3F.tar.gz\n",
        text,
    );
    var parsed = try tParseTaggedRequest(text);
    defer parsed.deinit();
    var github = (try release_mod.parseGitHubReleaseUrl(t_list_alloc, parsed.items[0].source.github_release_url)).?;
    defer github.deinit(t_list_alloc);
    try std.testing.expectEqualStrings(rec.source.?.asset_selector.?, github.file);
    try std.testing.expectEqualStrings(rec.resolved.?.tag.?, github.tag);
}

test "list argument formats encode query values and quote only install commands" {
    var aliases = [_]install_state.OwnedAlias{.{ .from = "zig&tool", .to = "zig$tool" }};
    var selected = [_][]const u8{"zig&tool"};
    var rec = tV2Record();
    rec.id = "cataggar/zig";
    rec.config.?.aliases = &aliases;
    rec.config.?.selected_commands = &selected;
    var records = [_]install_state.InventoryRecord{rec};
    const text = try tListRender(&records, .tags);
    defer t_list_alloc.free(text);
    try std.testing.expectEqualStrings("cataggar/zig@zigb-0.16.1 ?alias=zig%26tool:zig%24tool\n", text);
    var parsed = try tParseTaggedRequest(text);
    defer parsed.deinit();
    try std.testing.expectEqualStrings("zig&tool", parsed.items[0].config.aliases[0].source);
    try std.testing.expectEqualStrings("zig$tool", parsed.items[0].config.aliases[0].published);

    const command = try tListRender(&records, .install);
    defer t_list_alloc.free(command);
    try std.testing.expectEqualStrings(
        "ghr install cataggar/zig@zigb-0.16.1 \"?alias=zig%26tool:zig%24tool\" --bin \"zig&tool\"\n",
        command,
    );

    records[0].config.?.aliases = &.{};
    records[0].config.?.selected_commands = null;
    records[0].resolved.?.tag = "v1\"$`\\";
    const raw = try tListRender(&records, .tags);
    defer t_list_alloc.free(raw);
    try std.testing.expectEqualStrings("cataggar/zig@v1\"$`\\\n", raw);
    const quoted = try tListRender(&records, .install);
    defer t_list_alloc.free(quoted);
    try std.testing.expectEqualStrings("ghr install \"cataggar/zig@v1\\\"\\$\\`\\\\\"\n", quoted);
}

test "list --tags emits best-effort legacy definitions without warnings" {
    const key = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
    var legacy = tV1Record();
    legacy.minisign = key;
    legacy.verified = "skipped";
    var wasm = tV1Record();
    wasm.kind = .v1_wasm;
    wasm.id = "burntsushi/ripgrep/mod";
    wasm.asset = "mod.wasm";
    var incomplete = tV2Record();
    incomplete.config.?.verification_policy_json = "{\"require\":{\"checksum\":true},\"skip_checksum\":true}";
    var records = [_]install_state.InventoryRecord{ legacy, wasm, incomplete };
    const result = try tListRenderWithErr(&records, .tags);
    defer t_list_alloc.free(result.out);
    defer t_list_alloc.free(result.err);
    try std.testing.expectEqualStrings(
        "burntsushi/ripgrep/mod.wasm@14.1.0\n" ++
            "burntsushi/ripgrep@14.1.0 ?minisign=" ++ key ++ " --skip-verify\n" ++
            "cataggar/zig@zigb-0.16.1 ?id=zigb --skip-checksum\n",
        result.out,
    );
    try std.testing.expectEqualStrings("", result.err);
    try std.testing.expect(!result.failed);
}

test "list argument formats report damaged state without partial definitions" {
    var unsupported = tV2Record();
    unsupported.config.?.verification_policy_json = "{\"skip_verify\":\"yes\"}";
    var unrepresentable = tV1Record();
    unrepresentable.id = "example/newline";
    unrepresentable.tag = "v1\nv2";
    const broken: install_state.InventoryRecord = .{
        .kind = .v2,
        .status = .corrupt,
        .reason = .malformed_json,
        .path = "_v2/units/u-bad/_unit",
        .id = "bad",
    };
    var records = [_]install_state.InventoryRecord{ tV1Record(), unsupported, unrepresentable, broken };
    for ([_]ListFormat{ .tags, .install }) |format| {
        const result = try tListRenderWithErr(&records, format);
        defer t_list_alloc.free(result.out);
        defer t_list_alloc.free(result.err);
        try std.testing.expectEqualStrings(
            if (format == .install) "ghr install burntsushi/ripgrep@14.1.0\n" else "burntsushi/ripgrep@14.1.0\n",
            result.out,
        );
        try std.testing.expect(std.mem.indexOf(u8, result.err, "UnsupportedVerificationPolicy") != null);
        try std.testing.expect(std.mem.indexOf(u8, result.err, "UnrepresentableInstallSource") != null);
        try std.testing.expect(std.mem.indexOf(u8, result.err, "malformed_json") != null);
        try std.testing.expect(result.failed);
    }
}

test "list --json separates source intent from resolved provenance" {
    var commands = [_]install_state.OwnedCommand{
        .{ .name = "zigb", .source_name = "zig", .relative_target = "bin/zig", .kind = "native" },
    };
    var aliases = [_]install_state.OwnedAlias{.{ .from = "zig", .to = "zigb" }};
    var v2 = tV2Record();
    v2.commands = &commands;
    v2.config = .{ .aliases = &aliases, .selected_commands = null, .minisign = null };
    v2.resolved = .{
        .tag = "zigb-0.16.1",
        .asset = "zig.tar.xz",
        .api_asset_id = 7,
        .download_url = "https://github.com/cataggar/zig/releases/download/zigb-0.16.1/zig.tar.xz",
    };
    var records = [_]install_state.InventoryRecord{v2};

    const text = try tListRender(&records, .json);
    defer t_list_alloc.free(text);

    var parsed = try std.json.parseFromSlice(std.json.Value, t_list_alloc, text, .{});
    defer parsed.deinit();
    const unit = parsed.value.object.get("units").?.array.items[0];
    try std.testing.expectEqualStrings("install-records", parsed.value.object.get("form").?.string);
    try std.testing.expectEqualStrings("zigb", unit.object.get("id").?.string);
    try std.testing.expectEqualStrings("v2", unit.object.get("kind").?.string);
    try std.testing.expectEqual(false, unit.object.get("legacy").?.bool);

    const definition = unit.object.get("definition").?.object;
    const source = definition.get("source").?.object;
    try std.testing.expectEqualStrings("github", source.get("kind").?.string);
    try std.testing.expectEqualStrings("cataggar", source.get("owner").?.string);
    // The reproducible definition uses source intent, never the resolved URL.
    try std.testing.expect(source.get("url").? == .null);
    try std.testing.expectEqualStrings(
        "zigb",
        definition.get("config").?.object.get("aliases").?.array.items[0].object.get("to").?.string,
    );
    // Provenance is reported separately.
    try std.testing.expect(std.mem.indexOf(
        u8,
        unit.object.get("resolved").?.object.get("download_url").?.string,
        "releases/download",
    ) != null);
}

test "list --json reports a legacy unit with a null definition" {
    var records = [_]install_state.InventoryRecord{tV1Record()};
    const text = try tListRender(&records, .json);
    defer t_list_alloc.free(text);

    var parsed = try std.json.parseFromSlice(std.json.Value, t_list_alloc, text, .{});
    defer parsed.deinit();
    const unit = parsed.value.object.get("units").?.array.items[0];
    try std.testing.expectEqualStrings("v1", unit.object.get("kind").?.string);
    try std.testing.expectEqual(true, unit.object.get("legacy").?.bool);
    // v1 never records the intent needed to rebuild an install, so nothing is
    // invented for it.
    try std.testing.expect(unit.object.get("definition").? == .null);
    try std.testing.expectEqualStrings("14.1.0", unit.object.get("resolved").?.object.get("tag").?.string);
}

test "list --json reports damaged units with their status and reason" {
    const broken: install_state.InventoryRecord = .{
        .kind = .v2,
        .status = .unsupported,
        .reason = .unsupported_schema,
        .path = "_v2/units/u-future/_unit",
        .id = "future",
    };
    var records = [_]install_state.InventoryRecord{broken};
    const text = try tListRender(&records, .json);
    defer t_list_alloc.free(text);

    var parsed = try std.json.parseFromSlice(std.json.Value, t_list_alloc, text, .{});
    defer parsed.deinit();
    const unit = parsed.value.object.get("units").?.array.items[0];
    try std.testing.expectEqualStrings("unsupported", unit.object.get("status").?.string);
    try std.testing.expectEqualStrings("unsupported_schema", unit.object.get("reason").?.string);
}

test "list --json escapes control bytes in metadata values" {
    var v2 = tV2Record();
    v2.source = .{ .kind = .github, .owner = "o", .repo = "r", .tag = "v1\"x" };
    var records = [_]install_state.InventoryRecord{v2};
    const text = try tListRender(&records, .json);
    defer t_list_alloc.free(text);

    var parsed = try std.json.parseFromSlice(std.json.Value, t_list_alloc, text, .{});
    defer parsed.deinit();
    const unit = parsed.value.object.get("units").?.array.items[0];
    try std.testing.expectEqualStrings(
        "v1\"x",
        unit.object.get("definition").?.object.get("source").?.object.get("tag").?.string,
    );
}

fn printUsage(w: *Writer) !void {
    try w.print(
        \\ghr - A toolkit for GitHub releases
        \\
        \\USAGE:
        \\    ghr <COMMAND> [OPTIONS]
        \\
        \\COMMANDS:
        \\    list [--ids|--tags|--install|--full|--json]  List installed tools
        \\    install <source> [<source> ...]      Install one or more tools by install id
        \\    uninstall <id> [<id> ...]            Remove one or more installed units by id
        \\    download <spec> [<spec> ...]         Download one or more release assets
        \\    link <id>|[--path] <name>            (WSL) Link Windows install/PATH commands by ID or name
        \\    unlink <id>|[--path] <name>          (WSL) Remove ghr-created WSL links by ID or name
        \\    path add [--dry-run]                 Add ghr's bin dir to your user PATH
        \\    path [bin|tools|cache]               Show ghr directories
        \\    validate <SUBCOMMAND>                Run validations against published artifacts
        \\    minisign <SUBCOMMAND>                Generate signing keys or sign release artifacts
        \\    version                              Print version and exit
        \\
        \\Each <source> is `owner/repo[@tag]` (auto-pick asset),
        \\`owner/repo/name[@tag]` (tool or asset), a GitHub release URL, or a
        \\direct URL with an explicit `"?id=<id>"`.
        \\Run 'ghr <COMMAND> --help' to show help for a specific command.
        \\
        \\ENVIRONMENT:
        \\    GH_HOST                 Default GitHub hostname (for install, download, minisign generate)
        \\    SSL_CERT_FILE           Absolute path to a PEM CA bundle for HTTPS
        \\    GHR_PRECOMPILE          Set to 0 to neither make nor use precompiled wasm tools
        \\
        \\OPTIONS:
        \\    -h, --help              Show this help
        \\    -h, --hostname <host>   GitHub hostname for install/download/minisign generate
        \\    --debug                 Show diagnostic output for debugging
        \\    --no-auth               Skip GitHub authentication
        \\    --skip-verify           Skip every verification step: checksum, minisign,
        \\                            sigstore sidecar, GitHub attestation, authenticode
        \\    --minisign <pubkey>     Require minisign signature (install/download only);
        \\                            <pubkey> is a base64 minisign public key string
        \\    --keep-going            For multi-spec install/download, continue past
        \\                            per-spec failures and exit non-zero with a summary
        \\
    , .{});
}

test {
    // Ensure tests in imported modules are discovered by `zig build test`.
    // Zig 0.16 does not auto-include tests from indirectly referenced files.
    _ = @import("attestation.zig");
    _ = @import("install.zig");
    _ = @import("release.zig");
    _ = @import("ensurepath.zig");
    _ = @import("dirs.zig");
    _ = @import("dns.zig");
    _ = @import("http.zig");
    _ = @import("archive.zig");
    _ = @import("auth.zig");
    _ = @import("download.zig");
    _ = @import("validate.zig");
    _ = @import("link.zig");
    _ = @import("minisign_cmd.zig");
    _ = @import("minisign_generate.zig");
    _ = @import("der.zig");
    _ = @import("rfc3161.zig");
    _ = @import("snappy.zig");
    _ = @import("install_request.zig");
    _ = @import("install_state.zig");
    _ = @import("command_plan.zig");
    _ = @import("install_state_write.zig");
    _ = @import("install_txn.zig");
}
