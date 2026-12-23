//! Precompiled copies of installed wasm modules, shared by ghr and its shim.
//!
//! `wasmtime compile` turns `<stem>.wasm` into native code once, so later runs
//! skip loading and checking the module. ghr does this during install. The shim
//! uses the copy, and makes a new one after Wasmtime or the CPU changes.
//!
//! Wasmtime reports a copy it cannot load with an ordinary failure status, and
//! retrying after a failure could repeat work the tool already did. So the file
//! name is a key over everything that decides whether the copy loads, and
//! callers run the `.wasm` whenever no copy has the current key.
//!
//! A copy runs outside the wasm sandbox, so it must come from ghr or its shim.
//! Copies live in a directory that ghr creates after extracting the archive, that
//! the module cannot reach, and that only the owner can write to.

const std = @import("std");
const builtin = @import("builtin");

const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
const Allocator = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;

const host_is_windows = builtin.target.os.tag == .windows;
const retry_after_seconds = 24 * 60 * 60;

/// The directory in a wasm unit that holds its precompiled copies.
pub const copies_dir = "_precompiled";
const lock_name = "lock";

// Set explicitly, because a umask such as 000 would let other users replace
// native code that this user runs.
const has_modes = @hasDecl(File.Permissions, "fromMode");
const file_permissions: File.Permissions = if (has_modes) .fromMode(0o644) else .default_file;
const dir_permissions: File.Permissions = if (has_modes) .fromMode(0o755) else .default_dir;

/// Create an empty directory for copies in a staged unit, replacing anything the
/// archive put there. The shim never creates it.
pub fn createCopiesDir(io: Io, unit_dir: Dir) !void {
    try unit_dir.deleteTree(io, copies_dir);
    try unit_dir.createDir(io, copies_dir, dir_permissions);
}

/// Set to `0` to neither make nor use precompiled copies.
pub const env_var = "GHR_PRECOMPILE";

/// False when the user turned precompiling off, or set a variable that changes
/// how Wasmtime compiles. Wasmtime reads any of its options from variables such as
/// `WASMTIME_WASM_FUEL`, and refuses a copy that was made without them.
pub fn enabled(environ: *const std.process.Environ.Map) bool {
    if (environ.get(env_var)) |value| if (std.mem.eql(u8, value, "0")) return false;
    var variables = environ.iterator();
    while (variables.next()) |variable| {
        const name = variable.key_ptr.*;
        if (!std.ascii.startsWithIgnoreCase(name, "WASMTIME_")) continue;
        const harmless = for ([_][]const u8{ "WASMTIME_HOME", "WASMTIME_LOG", "WASMTIME_LOG_NO_CONTEXT" }) |known| {
            if (std.ascii.eqlIgnoreCase(name, known)) break true;
        } else false;
        if (!harmless) return false;
    }
    return true;
}

/// Find `name` in the directories of `PATH`, then in `extra_dir`. The result is
/// allocator-owned.
pub fn resolveOnPath(
    allocator: Allocator,
    io: Io,
    environ: *const std.process.Environ.Map,
    name: []const u8,
    extra_dir: ?[]const u8,
) ?[]const u8 {
    if (environ.get("PATH")) |path_value| {
        var dirs = std.mem.tokenizeScalar(u8, path_value, std.fs.path.delimiter);
        while (dirs.next()) |dir| {
            if (resolveInDir(allocator, io, dir, name)) |found| return found;
        }
    }
    return resolveInDir(allocator, io, extra_dir orelse return null, name);
}

fn resolveInDir(allocator: Allocator, io: Io, dir: []const u8, name: []const u8) ?[]const u8 {
    const extensions: []const []const u8 = if (host_is_windows)
        &.{ ".exe", ".cmd", ".bat", ".com", "" }
    else
        &.{""};
    for (extensions) |extension| {
        const candidate = allocator.print("{s}{c}{s}{s}", .{ dir, std.fs.path.sep, name, extension }) catch return null;
        if (Dir.cwd().access(io, candidate, .{})) |_| return candidate else |_| {}
        allocator.free(candidate);
    }
    return null;
}

/// A wasm module that can be precompiled for the current runtime and CPU.
pub const Module = struct {
    /// The Wasmtime executable that the key describes. It both makes and runs the
    /// copy, since a symlink on `PATH` could change to another version meanwhile.
    executable: Executable,
    wasm_path: []const u8,
    /// The unit's `copies_dir`.
    dir: []const u8,
    /// Options that affect code generation, passed to `wasmtime compile`.
    flags: []const []const u8,
    /// Path of the precompiled copy with the current key.
    path: []const u8,

    /// Open the precompiled copy, or return null when there is none. Keep the
    /// file open while Wasmtime runs: its lock stops another process that has a
    /// different key from deleting the copy.
    pub fn open(self: Module, io: Io) ?File {
        const file = Dir.openFileAbsolute(io, self.path, .{
            .lock = .shared,
            .lock_nonblocking = true,
        }) catch return null;
        // It may have been deleted between being opened and being locked.
        Dir.accessAbsolute(io, self.path, .{}) catch {
            file.close(io);
            return null;
        };
        if (!canExecuteFrom(file)) {
            file.close(io);
            return null;
        }
        return file;
    }

    pub const CompileError = error{
        /// Another process is precompiling this module.
        Busy,
        /// A recent attempt with this key failed.
        FailedBefore,
        /// Wasmtime is too old to run a precompiled copy as this module.
        UnsupportedRuntime,
        /// The unit is on a file system that does not allow running native code.
        NotExecutable,
        CompileFailed,
        /// The compiler could not be started, Wasmtime changed while it ran, or
        /// the copy could not be written.
        Interrupted,
        OutOfMemory,
    };

    /// Make the precompiled copy and delete copies with other keys.
    pub fn compile(self: Module, arena: Allocator, io: Io) CompileError!void {
        const failed_marker = try arena.print("{s}.failed", .{self.path});
        if (Dir.cwd().statFile(io, failed_marker, .{})) |marker| {
            const age = Io.Timestamp.now(io, .real).toSeconds() - marker.mtime.toSeconds();
            if (age < retry_after_seconds) return error.FailedBefore;
        } else |_| {}

        const lock_path = try arena.print("{s}{c}{s}", .{ self.dir, std.fs.path.sep, lock_name });
        const lock = Dir.createFileAbsolute(io, lock_path, .{
            .truncate = false,
            .permissions = file_permissions,
            .lock = .exclusive,
            .lock_nonblocking = true,
        }) catch |err| return switch (err) {
            error.WouldBlock => error.Busy,
            else => error.Interrupted,
        };
        defer lock.close(io);

        if (self.open(io)) |existing| {
            existing.close(io);
            return;
        }

        self.compileLocked(arena, io) catch |err| {
            switch (err) {
                // Trying again would probably fail the same way. The cause may
                // still be temporary, such as a full disk, so it expires.
                error.UnsupportedRuntime, error.NotExecutable, error.CompileFailed => {
                    Dir.deleteFileAbsolute(io, failed_marker) catch {};
                    if (Dir.createFileAbsolute(io, failed_marker, .{ .exclusive = true, .permissions = file_permissions })) |marker| marker.close(io) else |_| {}
                },
                else => {},
            }
            return err;
        };
        deleteCopies(io, self.dir, std.fs.path.basename(self.path));
    }

    fn compileLocked(self: Module, arena: Allocator, io: Io) CompileError!void {
        if (!try canRunPrecompiled(arena, io, self.executable.path)) return error.UnsupportedRuntime;

        // A unique name, because a killed ghr can leave its compiler running.
        var random: [8]u8 = undefined;
        io.random(&random);
        const temp_path = try arena.print("{s}.{x}.tmp", .{ self.path, &random });
        var renamed = false;
        defer if (!renamed) Dir.deleteFileAbsolute(io, temp_path) catch {};
        // Wasmtime keeps the permissions of a file that exists.
        const empty = Dir.createFileAbsolute(io, temp_path, .{
            .read = true,
            .exclusive = true,
            .permissions = file_permissions,
        }) catch return error.Interrupted;
        const executable = canExecuteFrom(empty);
        empty.close(io);
        if (!executable) return error.NotExecutable;

        var argv: std.ArrayListUnmanaged([]const u8) = .empty;
        try argv.appendSlice(arena, &.{ self.executable.path, "compile" });
        try argv.appendSlice(arena, self.flags);
        try argv.appendSlice(arena, &.{ "-o", temp_path, self.wasm_path });
        var child = std.process.spawn(io, .{
            .argv = argv.items,
            .stdin = .ignore,
            .stdout = .ignore,
            .stderr = .ignore,
        }) catch return error.Interrupted;
        switch (child.wait(io) catch return error.Interrupted) {
            .exited => |code| if (code != 0) return error.CompileFailed,
            else => return error.CompileFailed,
        }

        {
            const file = Dir.openFileAbsolute(io, temp_path, .{ .mode = .read_write }) catch return error.CompileFailed;
            defer file.close(io);
            if ((file.length(io) catch return error.Interrupted) == 0) return error.CompileFailed;
            // Never let a crash leave a partial file under the final name.
            file.sync(io) catch return error.Interrupted;
        }
        const now = Dir.cwd().statFile(io, self.executable.path, .{}) catch return error.Interrupted;
        if (!sameFileVersion(now, self.executable.stat)) return error.Interrupted;
        Dir.renameAbsolute(temp_path, self.path, io) catch return error.Interrupted;
        renamed = true;
    }
};

/// Describe how to precompile `wasm_path` for `runtime`, or return null when a
/// copy could not be relied on: the runtime is a launcher that may start any
/// version, the arguments include something other than known options, or the CPU
/// cannot be identified. `run_args` are the manifest's `runtimeArgs` after
/// `${GHR_TOOL_DIR}` expansion. Slices in the result live in `arena`.
pub fn describe(
    arena: Allocator,
    io: Io,
    runtime: []const u8,
    run_args: []const []const u8,
    wasm_path: []const u8,
) Allocator.Error!?Module {
    if (!std.fs.path.isAbsolute(wasm_path)) return null;
    const unit_dir = std.fs.path.dirname(wasm_path) orelse return null;
    if (!std.mem.endsWith(u8, wasm_path, ".wasm")) return null;

    const dir = try std.fs.path.join(arena, &.{ unit_dir, copies_dir });
    if (!isPrivateDir(io, dir)) return null;
    const flags = (try compileFlags(arena, io, run_args, unit_dir)) orelse return null;
    const executable = (try runtimeExecutable(arena, io, runtime, host_is_windows)) orelse return null;
    const wasm = Dir.cwd().statFile(io, wasm_path, .{}) catch return null;

    var hash: Sha256 = .init(.{});
    hash.update("ghr-cwasm-1");
    hashText(&hash, std.fs.path.basename(wasm_path));
    hashText(&hash, executable.path);
    hashFileVersion(&hash, executable.stat);
    hashFileVersion(&hash, wasm);
    for (flags) |flag| hashText(&hash, flag);
    if (!hashCpu(&hash)) return null;
    const digest = hash.finalResult();

    return .{
        .executable = executable,
        .wasm_path = wasm_path,
        .dir = dir,
        .flags = flags,
        .path = try arena.print("{s}{c}{x}.cwasm", .{ dir, std.fs.path.sep, digest[0..16] }),
    };
}

pub const Launch = struct {
    /// The Wasmtime executable to start.
    executable: []const u8,
    /// Its arguments, ending with the precompiled copy.
    args: []const []const u8,
    /// Keep open until the runtime exits. See `Module.open`.
    lock: File,
};

/// Arguments that run the precompiled copy of `wasm_path`, making it first if
/// needed. Null means to run the `.wasm` as the manifest says.
pub fn prepareLaunch(
    arena: Allocator,
    io: Io,
    runtime: []const u8,
    run_args: []const []const u8,
    wasm_path: []const u8,
) ?Launch {
    if (!standardStreamsAreOpen()) return null;
    const module = (describe(arena, io, runtime, run_args, wasm_path) catch return null) orelse return null;
    const lock = module.open(io) orelse lock: {
        module.compile(arena, io) catch return null;
        break :lock module.open(io) orelse return null;
    };
    const args = launchArgs(arena, module, run_args) catch {
        lock.close(io);
        return null;
    };
    return .{ .executable = module.executable.path, .args = args, .lock = lock };
}

fn launchArgs(arena: Allocator, module: Module, run_args: []const []const u8) Allocator.Error![]const []const u8 {
    var args: std.ArrayListUnmanaged([]const u8) = .empty;
    try args.append(arena, run_args[0]);
    // The guest sees the same program name as when the `.wasm` runs.
    try args.appendSlice(arena, &.{ "--allow-precompiled", "--argv0", std.fs.path.basename(module.wasm_path) });
    try args.appendSlice(arena, run_args[1..]);
    try args.append(arena, module.path);
    return args.items;
}

/// Whether `path` is a directory, not a link to one, that only its owner can
/// write to.
fn isPrivateDir(io: Io, path: []const u8) bool {
    const stat = Dir.cwd().statFile(io, path, .{ .follow_symlinks = false }) catch return false;
    if (stat.kind != .directory) return false;
    return !has_modes or stat.permissions.toMode() & 0o022 == 0;
}

/// Whether ghr or its shim gives files such a name: a key, then `.cwasm`, then
/// nothing, `.failed`, or a random part and `.tmp`.
fn isOwnFileName(name: []const u8) bool {
    const key_len = 32;
    if (name.len < key_len) return false;
    for (name[0..key_len]) |c| if (!std.ascii.isHex(c)) return false;
    const suffix = name[key_len..];
    return std.mem.eql(u8, suffix, ".cwasm") or std.mem.eql(u8, suffix, ".cwasm.failed") or
        (std.mem.startsWith(u8, suffix, ".cwasm.") and std.mem.endsWith(u8, suffix, ".tmp"));
}

/// Delete the files that ghr or its shim made in the copies directory `path`,
/// except the lock, the file named `keep`, and any copy that is running.
fn deleteCopies(io: Io, path: []const u8, keep: []const u8) void {
    var dir = Dir.openDirAbsolute(io, path, .{ .iterate = true }) catch return;
    defer dir.close(io);
    var entries = dir.iterate();
    while (entries.next(io) catch return) |entry| {
        if (!isOwnFileName(entry.name) or std.mem.eql(u8, entry.name, keep)) continue;
        if (!std.mem.endsWith(u8, entry.name, ".cwasm")) {
            dir.deleteFile(io, entry.name) catch {};
            continue;
        }
        const file = dir.openFile(io, entry.name, .{
            // NFS needs write access for an exclusive lock.
            .mode = .read_write,
            .lock = .exclusive,
            .lock_nonblocking = true,
        }) catch continue;
        defer file.close(io);
        dir.deleteFile(io, entry.name) catch {};
    }
}

/// The options in `run_args` that `wasmtime compile` must share with
/// `wasmtime run`, or null when the module should not be precompiled.
fn compileFlags(
    arena: Allocator,
    io: Io,
    run_args: []const []const u8,
    unit_dir: []const u8,
) Allocator.Error!?[]const []const u8 {
    if (run_args.len == 0 or !std.mem.eql(u8, run_args[0], "run")) return null;
    var flags: std.ArrayListUnmanaged([]const u8) = .empty;
    var i: usize = 1;
    while (i < run_args.len) : (i += 1) {
        const arg = run_args[i];
        if (arg.len < 2 or arg[0] != '-') return null;
        const name_len = if (arg[1] == '-') std.mem.indexOfScalar(u8, arg, '=') orelse arg.len else 2;
        const name = arg[0..name_len];
        const value = if (name_len == arg.len) value: {
            i += 1;
            if (i == run_args.len) return null;
            break :value run_args[i];
        } else if (arg[name_len] == '=') arg[name_len + 1 ..] else arg[name_len..];

        const option = std.meta.stringToEnum(Option, name) orelse return null;
        switch (option) {
            .@"-O", .@"--optimize", .@"-S", .@"--wasi" => {},
            .@"-W", .@"--wasm" => {
                // `run` adds interruption checks for a timeout; `compile` does
                // not, and the copy would then fail to load.
                var settings = std.mem.tokenizeScalar(u8, value, ',');
                while (settings.next()) |setting| {
                    const key = std.mem.sliceTo(setting, '=');
                    if (std.mem.eql(u8, key, "timeout")) return null;
                }
            },
            .@"--dir" => {
                // The guest must not be able to write to the copies. Allow only
                // directories that are really inside the unit and beside them.
                // A relative path depends on where the user runs the tool.
                const host_dir = value[0 .. std.mem.indexOf(u8, value, "::") orelse value.len];
                if (std.fs.path.isAbsolute(host_dir)) {
                    const real_host_dir = try realPath(arena, io, host_dir) orelse return null;
                    const real_unit_dir = try realPath(arena, io, unit_dir) orelse return null;
                    const inner = pathInside(real_host_dir, real_unit_dir) orelse return null;
                    if (std.ascii.startsWithIgnoreCase(inner, copies_dir)) return null;
                }
                continue;
            },
            .@"--env" => continue,
        }
        try flags.appendSlice(arena, &.{ name, value });
    }
    return flags.items;
}

/// `wasmtime run` options that are understood here. Others, such as `-D` and
/// `--profile`, can make `run` expect different code than `compile` produces, and
/// `-C` can name files that the key does not cover.
const Option = enum {
    @"-O",
    @"--optimize",
    @"-W",
    @"--wasm",
    @"-S",
    @"--wasi",
    @"--dir",
    @"--env",
};

fn realPath(arena: Allocator, io: Io, path: []const u8) Allocator.Error!?[]const u8 {
    return Dir.cwd().realPathFileAlloc(io, path, arena) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => null,
    };
}

/// The part of `path` below the directory `parent`, or null when it is not
/// strictly inside. Both are real paths.
fn pathInside(path: []const u8, parent: []const u8) ?[]const u8 {
    if (path.len <= parent.len + 1 or !std.mem.startsWith(u8, path, parent)) return null;
    if (!std.fs.path.isSep(path[parent.len])) return null;
    return path[parent.len + 1 ..];
}

const Executable = struct { path: []const u8, stat: File.Stat };

/// Anything smaller is a launcher (a script, or a shim from Scoop or
/// Chocolatey), not Wasmtime with its compiler.
const min_runtime_size = 4 * 1024 * 1024;

/// The Wasmtime executable that `runtime` starts. Null when it is some other
/// launcher, which could start a different version without itself changing.
fn runtimeExecutable(
    arena: Allocator,
    io: Io,
    runtime: []const u8,
    windows: bool,
) Allocator.Error!?Executable {
    const target = if (windows) (try shimTarget(arena, io, runtime)) orelse runtime else runtime;
    // Resolves symlinks to version managers such as mise, whose single binary
    // then fails the name check.
    const path = try realPath(arena, io, target) orelse return null;
    const base = std.fs.path.basename(path);
    if (!std.mem.eql(u8, base, "wasmtime") and !std.ascii.eqlIgnoreCase(base, "wasmtime.exe")) return null;
    const stat = Dir.cwd().statFile(io, path, .{}) catch return null;
    if (stat.kind != .file or stat.size < min_runtime_size) return null;
    return .{ .path = path, .stat = stat };
}

/// The native target of a ghr shim, from the `<stem>.ghr` manifest beside it.
fn shimTarget(arena: Allocator, io: Io, path: []const u8) Allocator.Error!?[]const u8 {
    const stem = if (std.ascii.endsWithIgnoreCase(path, ".exe")) path[0 .. path.len - ".exe".len] else path;
    const manifest_path = try arena.print("{s}.ghr", .{stem});
    const raw = Dir.cwd().readFileAlloc(io, manifest_path, arena, .limited(64 * 1024)) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    var diagnostics: std.zon.parse.Diagnostics = undefined;
    const manifest = std.zon.parse.fromSlice(struct { target: []const u8 = "" }, .{
        .gpa = arena,
        .arena = arena,
        .source = try arena.dupeSentinel(u8, raw, 0),
        .diagnostics = &diagnostics,
        .ignore_unknown_fields = true,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ParseZon => return null,
    };
    return if (manifest.target.len > 0) manifest.target else null;
}

fn canRunPrecompiled(arena: Allocator, io: Io, runtime: []const u8) Allocator.Error!bool {
    const help = std.process.run(arena, io, .{
        .argv = &.{ runtime, "run", "--help" },
        .stdout_limit = .limited(1024 * 1024),
        .stderr_limit = .limited(1024 * 1024),
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    return std.mem.indexOf(u8, help.stdout, "--allow-precompiled") != null and
        std.mem.indexOf(u8, help.stdout, "--argv0") != null;
}

fn hashText(hash: *Sha256, text: []const u8) void {
    hashInt(hash, text.len);
    hash.update(text);
}

fn hashInt(hash: *Sha256, value: u64) void {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, value, .little);
    hash.update(&bytes);
}

/// Whole seconds, because some archives and caches drop finer precision.
fn hashFileVersion(hash: *Sha256, stat: File.Stat) void {
    hashInt(hash, stat.size);
    hashInt(hash, @bitCast(stat.mtime.toSeconds()));
}

/// Whether nothing replaced the file between `a` and `b`. The change time also
/// tells when it was moved away and back.
fn sameFileVersion(a: File.Stat, b: File.Stat) bool {
    return a.inode == b.inode and a.size == b.size and
        a.mtime.nanoseconds == b.mtime.nanoseconds and a.ctime.nanoseconds == b.ctime.nanoseconds;
}

/// Linux does not let Wasmtime run code from a file on a `noexec` file system.
fn canExecuteFrom(file: File) bool {
    if (builtin.os.tag != .linux) return true;
    const len = std.heap.page_size_min;
    const mapped = std.posix.mmap(null, len, .{ .READ = true, .EXEC = true }, .{ .TYPE = .PRIVATE }, file.handle, 0) catch return false;
    std.posix.munmap(mapped);
    return true;
}

/// When a standard stream is closed, the next file that this process opens takes
/// its place, and the tool would then read the precompiled copy as its input.
fn standardStreamsAreOpen() bool {
    if (host_is_windows) return true;
    for (0..3) |fd| {
        const result = std.posix.system.fcntl(@intCast(fd), std.posix.F.GETFD, @as(usize, 0));
        if (std.posix.errno(result) != .SUCCESS) return false;
    }
    return true;
}

/// Add what identifies the CPU's instruction set to the key, since native code
/// from one machine may not run on another. Returns false when it is unknown.
/// Leaves out values that can differ between cores of one machine.
fn hashCpu(hash: *Sha256) bool {
    hashInt(hash, std.heap.pageSize());
    switch (builtin.target.cpu.arch) {
        .x86, .x86_64 => {
            const max_leaf = cpuid(0, 0).eax;
            const max_extended_leaf = cpuid(0x8000_0000, 0).eax;
            // Instruction set extensions only: these leaves also report the
            // core number and features that hybrid CPUs vary by core.
            const base = cpuid(1, 0).ecx & 0x7ED8_3203;
            hashInt(hash, base);
            const os_saves_registers = base & (1 << 27) != 0;
            hashInt(hash, if (os_saves_registers) xcr0() else 0);
            if (max_leaf >= 7) {
                const extended = cpuid(7, 0);
                hashInt(hash, extended.ebx & 0xF02F_0128);
                hashInt(hash, extended.ecx & 0x0000_5F42);
                hashInt(hash, extended.edx & 0x0080_0100);
                // AVX-VNNI, AVX512-BF16, and AVX-IFMA.
                if (extended.eax >= 1) hashInt(hash, cpuid(7, 1).eax & 0x0080_0030);
            }
            if (max_extended_leaf >= 0x8000_0001) hashInt(hash, cpuid(0x8000_0001, 0).ecx & 0x0021_0860);
            return true;
        },
        .aarch64 => {},
        // What follows may not cover every feature that Wasmtime uses.
        else => return false,
    }
    switch (builtin.target.os.tag) {
        .linux => {
            hashInt(hash, std.os.linux.getauxval(std.elf.AT.HWCAP));
            hashInt(hash, std.os.linux.getauxval(std.elf.AT.HWCAP2));
            return true;
        },
        .macos => {
            var family: u32 = 0;
            var len: usize = @sizeOf(u32);
            if (std.c.sysctlbyname("hw.cpufamily", &family, &len, null, 0) != 0) return false;
            hashInt(hash, family);
            // An x86_64 Wasmtime sees the CPU that this version of Rosetta emulates.
            var os_version: [64]u8 = undefined;
            len = os_version.len;
            if (std.c.sysctlbyname("kern.osversion", &os_version, &len, null, 0) != 0) return false;
            hashText(hash, os_version[0..len]);
            return true;
        },
        .windows => {
            for (0..128) |feature| hash.update(&.{@intFromBool(IsProcessorFeaturePresent(@intCast(feature)) != 0)});
            return true;
        },
        else => return false,
    }
}

extern "kernel32" fn IsProcessorFeaturePresent(feature: u32) callconv(.winapi) i32;

const CpuidLeaf = struct { eax: u32, ebx: u32, ecx: u32, edx: u32 };

fn cpuid(leaf: u32, subleaf: u32) CpuidLeaf {
    var eax: u32 = undefined;
    var ebx: u32 = undefined;
    var ecx: u32 = undefined;
    var edx: u32 = undefined;
    asm volatile ("cpuid"
        : [_] "={eax}" (eax),
          [_] "={ebx}" (ebx),
          [_] "={ecx}" (ecx),
          [_] "={edx}" (edx),
        : [_] "{eax}" (leaf),
          [_] "{ecx}" (subleaf),
    );
    return .{ .eax = eax, .ebx = ebx, .ecx = ecx, .edx = edx };
}

/// The register state the OS saves, which decides whether AVX is usable.
fn xcr0() u32 {
    return asm volatile (
        \\ xor %%ecx, %%ecx
        \\ xgetbv
        : [_] "={eax}" (-> u32),
        :
        : .{ .edx = true, .ecx = true });
}

const t_io = std.testing.io;

/// A shell script that stands in for Wasmtime in tests, padded to the size of a
/// real one. It appends its compile arguments to `calls` beside itself.
pub fn fakeRuntime(arena: Allocator, compile_script: []const u8) ![]const u8 {
    const padding = try arena.alloc(u8, min_runtime_size);
    @memset(padding, '#');
    return arena.print("#!/bin/sh\n{s}\nexit 0\n{s}", .{ compile_script, padding });
}

pub const fake_compile_script =
    \\if [ "$1" = run ]; then echo "--allow-precompiled --argv0"; exit 0; fi
    \\echo "$@" >> "${0%/*}/calls"
    \\while [ "$1" != -o ]; do shift; done
    \\echo native > "$2"
;

/// A directory with a module and a stand-in for Wasmtime.
const TestInstall = struct {
    tmp: std.testing.TmpDir,
    arena: std.heap.ArenaAllocator,
    root: []const u8 = "",
    runtime: []const u8 = "",
    wasm: []const u8 = "",

    const run_args = [_][]const u8{ "run", "-W", "gc=y", "--dir=." };

    fn init(self: *TestInstall) !void {
        self.* = .{ .tmp = std.testing.tmpDir(.{ .iterate = true }), .arena = .init(std.testing.allocator) };
        errdefer self.deinit();
        const a = self.arena.allocator();
        self.root = try self.tmp.dir.realPathFileAlloc(t_io, ".", a);
        try self.tmp.dir.createDirPath(t_io, "unit/lib");
        var unit = try self.tmp.dir.openDir(t_io, "unit", .{});
        defer unit.close(t_io);
        try createCopiesDir(t_io, unit);
        try self.write("unit/tool.wasm", "\x00asm");
        self.wasm = try a.print("{s}/unit/tool.wasm", .{self.root});
        self.runtime = try a.print("{s}/wasmtime", .{self.root});
        try self.writeRuntime(fake_compile_script);
    }

    fn deinit(self: *TestInstall) void {
        self.arena.deinit();
        self.tmp.cleanup();
    }

    fn write(self: *TestInstall, path: []const u8, data: []const u8) !void {
        const file = try self.tmp.dir.createFile(t_io, path, .{ .permissions = .executable_file });
        defer file.close(t_io);
        try file.writeStreamingAll(t_io, data);
    }

    fn writeRuntime(self: *TestInstall, body: []const u8) !void {
        try self.write("wasmtime", try fakeRuntime(self.arena.allocator(), body));
    }

    fn module(self: *TestInstall) !Module {
        return (try describe(self.arena.allocator(), t_io, self.runtime, &run_args, self.wasm)).?;
    }

    fn compileCount(self: *TestInstall) !usize {
        const calls = self.tmp.dir.readFileAlloc(t_io, "calls", self.arena.allocator(), .unlimited) catch return 0;
        return std.mem.count(u8, calls, "\n");
    }

    fn copies(self: *TestInstall) !usize {
        var dir = try self.tmp.dir.openDir(t_io, "unit/" ++ copies_dir, .{ .iterate = true });
        defer dir.close(t_io);
        var count: usize = 0;
        var entries = dir.iterate();
        while (try entries.next(t_io)) |entry| {
            if (!std.mem.eql(u8, entry.name, lock_name)) count += 1;
        }
        return count;
    }
};

test "compile flags keep what affects code and refuse what run treats differently" {
    if (host_is_windows) return error.SkipZigTest;
    var install: TestInstall = undefined;
    try install.init();
    defer install.deinit();
    const a = install.arena.allocator();
    const unit = std.fs.path.dirname(install.wasm).?;

    const flags = (try compileFlags(a, t_io, &.{
        "run",   "-W", "gc=y,threads=y", "-Wexceptions",                              "--wasm=simd", "-S",
        "p3=y",  "-O", "opt-level=2",    "--env",                                     "A=B",         "--env=C",
        "--dir", ".",  "--dir=..",       try a.print("--dir={s}/lib::/lib", .{unit}),
    }, unit)).?;
    const expected = [_][]const u8{ "-W", "gc=y,threads=y", "-W", "exceptions", "--wasm", "simd", "-S", "p3=y", "-O", "opt-level=2" };
    try std.testing.expectEqual(expected.len, flags.len);
    for (expected, flags) |want, got| try std.testing.expectEqualStrings(want, got);

    const refused = [_][]const []const u8{
        &.{},
        &.{"-Wgc"},
        &.{ "run", "-W" },
        &.{ "run", "-W", "gc=y,timeout=5s" },
        &.{ "run", "-D", "debug-info" },
        &.{ "run", "-C", "cache=n" },
        &.{ "run", "--profile=guest" },
        &.{ "run", "--allow-precompiled" },
        &.{ "run", "extra.wasm" },
    };
    for (refused) |args| try std.testing.expectEqual(null, try compileFlags(a, t_io, args, unit));
}

test "a module that can reach its precompiled copies is not precompiled" {
    if (host_is_windows) return error.SkipZigTest;
    var install: TestInstall = undefined;
    try install.init();
    defer install.deinit();
    const a = install.arena.allocator();
    const unit = std.fs.path.dirname(install.wasm).?;
    try install.tmp.dir.symLink(t_io, ".", "unit/self", .{});
    try install.tmp.dir.symLink(t_io, copies_dir, "unit/lib/copies", .{});
    try install.tmp.dir.createDirPath(t_io, "unit-sibling");

    for ([_][]const u8{ "", "/", "/.", "/lib/..", "/self", "/lib/copies", "/" ++ copies_dir, "/..", "-sibling", "/missing" }) |suffix| {
        const args = [_][]const u8{ "run", try a.print("--dir={s}{s}::/x", .{ unit, suffix }) };
        errdefer std.debug.print("allowed --dir={s}\n", .{args[1]});
        try std.testing.expectEqual(null, try describe(a, t_io, install.runtime, &args, install.wasm));
    }
    try std.testing.expectEqual(null, try describe(a, t_io, install.runtime, &.{ "run", "--dir=/" }, install.wasm));
    if (builtin.target.os.tag == .macos) {
        // An alias that resolving symlinks does not remove.
        const alias = [_][]const u8{ "run", try a.print("--dir=/System/Volumes/Data{s}::/x", .{unit}) };
        try std.testing.expectEqual(null, try describe(a, t_io, install.runtime, &alias, install.wasm));
    }
}

fn setUmask(mask: u32) u32 {
    // The Linux test build does not link libc.
    if (builtin.target.os.tag == .linux) return @intCast(std.os.linux.syscall1(.umask, mask));
    return std.c.umask(@intCast(mask));
}

test "only the owner can write to precompiled copies" {
    if (!has_modes) return error.SkipZigTest;
    var install: TestInstall = undefined;
    try install.init();
    defer install.deinit();
    const old_umask = setUmask(0);
    defer _ = setUmask(old_umask);

    var unit = try install.tmp.dir.openDir(t_io, "unit", .{});
    defer unit.close(t_io);
    try createCopiesDir(t_io, unit);
    const module = try install.module();
    try module.compile(install.arena.allocator(), t_io);
    for ([_][]const u8{ module.dir, module.path, try install.arena.allocator().print("{s}/{s}", .{ module.dir, lock_name }) }) |path| {
        const stat = try Dir.cwd().statFile(t_io, path, .{});
        try std.testing.expectEqual(0, stat.permissions.toMode() & 0o022);
    }
}

test "creating the copies directory discards whatever the archive put there" {
    if (host_is_windows) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(t_io, "outside");
    (try tmp.dir.createFile(t_io, "outside/keep", .{})).close(t_io);
    try tmp.dir.createDirPath(t_io, "unit");
    var unit = try tmp.dir.openDir(t_io, "unit", .{ .iterate = true });
    defer unit.close(t_io);

    try unit.createDirPath(t_io, copies_dir ++ "/nested");
    (try unit.createFile(t_io, copies_dir ++ "/planted.cwasm", .{})).close(t_io);
    try createCopiesDir(t_io, unit);
    try std.testing.expectError(error.FileNotFound, unit.access(t_io, copies_dir ++ "/planted.cwasm", .{}));

    // Links, including one that leads nowhere until the unit is installed.
    for ([_][]const u8{ "../outside", "../_unit/lib" }) |link_target| {
        try unit.deleteTree(t_io, copies_dir);
        try unit.symLink(t_io, link_target, copies_dir, .{});
        try createCopiesDir(t_io, unit);
        const stat = try unit.statFile(t_io, copies_dir, .{ .follow_symlinks = false });
        try std.testing.expectEqual(.directory, stat.kind);
    }
    try tmp.dir.access(t_io, "outside/keep", .{});
}

test "a copies directory that ghr did not create is not used" {
    if (!has_modes) return error.SkipZigTest;
    var install: TestInstall = undefined;
    try install.init();
    defer install.deinit();
    const a = install.arena.allocator();
    const module = try install.module();
    var unit = try install.tmp.dir.openDir(t_io, "unit", .{});
    defer unit.close(t_io);

    // Even in its own directory, a compile deletes only what ghr made.
    const notes = copies_dir ++ "/notes.txt";
    const old_copy = copies_dir ++ "/0123456789abcdef0123456789abcdef.cwasm";
    for ([_][]const u8{ notes, old_copy }) |path| (try unit.createFile(t_io, path, .{})).close(t_io);
    try module.compile(a, t_io);
    try unit.access(t_io, notes, .{});
    try std.testing.expectError(error.FileNotFound, unit.access(t_io, old_copy, .{}));

    try unit.setFilePermissions(t_io, copies_dir, .fromMode(0o777), .{});
    try std.testing.expectEqual(null, try describe(a, t_io, install.runtime, &TestInstall.run_args, install.wasm));
    try unit.setFilePermissions(t_io, copies_dir, .fromMode(0o755), .{});
    try std.testing.expect(try describe(a, t_io, install.runtime, &TestInstall.run_args, install.wasm) != null);
    try unit.rename(copies_dir, unit, "data", t_io);
    try std.testing.expectEqual(null, try describe(a, t_io, install.runtime, &TestInstall.run_args, install.wasm));
    try unit.symLink(t_io, "data", copies_dir, .{});
    try std.testing.expectEqual(null, try describe(a, t_io, install.runtime, &TestInstall.run_args, install.wasm));
}

test "a failed compile is tried again after a day" {
    if (host_is_windows) return error.SkipZigTest;
    var install: TestInstall = undefined;
    try install.init();
    defer install.deinit();
    const a = install.arena.allocator();
    const module = try install.module();
    const marker_path = try a.print("{s}.failed", .{module.path});
    const marker = try Dir.createFileAbsolute(t_io, marker_path, .{});
    defer marker.close(t_io);
    try std.testing.expectError(error.FailedBefore, module.compile(a, t_io));
    const yesterday: Io.Timestamp = .{ .nanoseconds = Io.Timestamp.now(t_io, .real).nanoseconds - 25 * std.time.ns_per_hour };
    try marker.setTimestamps(t_io, .{ .access_timestamp = .{ .new = yesterday }, .modify_timestamp = .{ .new = yesterday } });
    try module.compile(a, t_io);
    const copy = module.open(t_io).?;
    copy.close(t_io);
    try std.testing.expectError(error.FileNotFound, Dir.accessAbsolute(t_io, marker_path, .{}));
}

test "a launch compiles once, reuses the copy, and replaces it when the key changes" {
    if (host_is_windows) return error.SkipZigTest;
    var install: TestInstall = undefined;
    try install.init();
    defer install.deinit();
    const a = install.arena.allocator();

    const first = prepareLaunch(a, t_io, install.runtime, &TestInstall.run_args, install.wasm).?;
    first.lock.close(t_io);
    const again = prepareLaunch(a, t_io, install.runtime, &TestInstall.run_args, install.wasm).?;
    again.lock.close(t_io);
    try std.testing.expectEqual(@as(usize, 1), try install.compileCount());

    const path = (try install.module()).path;
    const expected = [_][]const u8{ "run", "--allow-precompiled", "--argv0", "tool.wasm", "-W", "gc=y", "--dir=.", path };
    try std.testing.expectEqual(expected.len, again.args.len);
    for (expected, again.args) |want, got| try std.testing.expectEqualStrings(want, got);

    // A changed runtime, module, or flag each needs a new copy.
    var paths: std.StringHashMapUnmanaged(void) = .empty;
    try paths.put(a, path, {});
    try install.write("unit/tool.wasm", "\x00asm changed");
    try paths.put(a, (try install.module()).path, {});
    try paths.put(a, (try describe(a, t_io, install.runtime, &.{ "run", "-W", "gc=n" }, install.wasm)).?.path, {});
    try install.writeRuntime(
        \\if [ "$1" = run ]; then echo "--allow-precompiled --argv0"; exit 0; fi
        \\echo upgraded >> "${0%/*}/calls"
        \\while [ "$1" != -o ]; do shift; done
        \\echo native > "$2"
    );
    try paths.put(a, (try install.module()).path, {});
    try std.testing.expectEqual(@as(u32, 4), paths.count());

    const upgraded = prepareLaunch(a, t_io, install.runtime, &TestInstall.run_args, install.wasm).?;
    upgraded.lock.close(t_io);
    try std.testing.expectEqual(@as(usize, 2), try install.compileCount());
    try std.testing.expectEqual(@as(usize, 1), try install.copies());
}

test "a copy in use survives a compile for another key" {
    if (host_is_windows) return error.SkipZigTest;
    var install: TestInstall = undefined;
    try install.init();
    defer install.deinit();
    const a = install.arena.allocator();

    const running = prepareLaunch(a, t_io, install.runtime, &TestInstall.run_args, install.wasm).?;
    const other_args = [_][]const u8{ "run", "-W", "gc=n" };
    const other = prepareLaunch(a, t_io, install.runtime, &other_args, install.wasm).?;
    other.lock.close(t_io);
    try std.testing.expectEqual(@as(usize, 2), try install.copies());
    running.lock.close(t_io);

    deleteCopies(t_io, (try install.module()).dir, "");
    try std.testing.expectEqual(@as(usize, 0), try install.copies());
}

test "a launch runs the module when its copy cannot be made" {
    if (host_is_windows) return error.SkipZigTest;
    const failures = [_][]const u8{
        "[ \"$1\" = run ] && echo \"--allow-precompiled --argv0\" && exit 0; echo x >> \"${0%/*}/calls\"; exit 3",
        "[ \"$1\" = run ] && echo \"--allow-precompiled --argv0\" && exit 0; echo x >> \"${0%/*}/calls\"; kill -9 $$",
        // An old Wasmtime without `--argv0`.
        "[ \"$1\" = run ] && echo x >> \"${0%/*}/calls\" && echo \"--allow-precompiled\"",
    };
    for (failures) |script| {
        var install: TestInstall = undefined;
        try install.init();
        defer install.deinit();
        const a = install.arena.allocator();
        try install.writeRuntime(script);
        for (0..2) |_| {
            try std.testing.expectEqual(null, prepareLaunch(a, t_io, install.runtime, &TestInstall.run_args, install.wasm));
        }
        try std.testing.expectEqual(@as(usize, 1), try install.compileCount());
        const module = try install.module();
        try std.testing.expectEqual(null, module.open(t_io));
    }
}

test "a launch runs the module while another process compiles it" {
    if (host_is_windows) return error.SkipZigTest;
    var install: TestInstall = undefined;
    try install.init();
    defer install.deinit();
    const module = try install.module();
    const lock = try install.tmp.dir.createFile(t_io, "unit/" ++ copies_dir ++ "/" ++ lock_name, .{ .lock = .exclusive });
    defer lock.close(t_io);
    try std.testing.expectError(error.Busy, module.compile(install.arena.allocator(), t_io));
    try std.testing.expectEqual(@as(usize, 0), try install.compileCount());
}

test "only Wasmtime itself identifies the runtime version" {
    if (host_is_windows) return error.SkipZigTest;
    var install: TestInstall = undefined;
    try install.init();
    defer install.deinit();
    const a = install.arena.allocator();
    const dir = install.tmp.dir;

    // A symlink, as ghr and Homebrew publish it.
    try dir.createDirPath(t_io, "bin");
    try dir.symLink(t_io, "../wasmtime", "bin/wasmtime", .{});
    const linked = (try runtimeExecutable(a, t_io, try a.print("{s}/bin/wasmtime", .{install.root}), false)).?;
    try std.testing.expectEqualStrings(install.runtime, linked.path);

    // A version manager's binary, a launcher script, and a missing file.
    try dir.createDirPath(t_io, "shims");
    try dir.copyFile("wasmtime", dir, "mise", t_io, .{});
    try dir.symLink(t_io, "../mise", "shims/wasmtime", .{});
    try std.testing.expectEqual(null, try runtimeExecutable(a, t_io, try a.print("{s}/shims/wasmtime", .{install.root}), false));
    try dir.createDirPath(t_io, "script");
    try install.write("script/wasmtime", "#!/bin/sh\nexec wasmtime-$VERSION \"$@\"\n");
    try std.testing.expectEqual(null, try runtimeExecutable(a, t_io, try a.print("{s}/script/wasmtime", .{install.root}), false));
    try std.testing.expectEqual(null, try runtimeExecutable(a, t_io, try a.print("{s}/none/wasmtime", .{install.root}), false));

    // A ghr shim on Windows names its target in the manifest beside it.
    try install.write("script/wasmtime.ghr", try a.print(".{{ .version = 1, .target = \"{s}\" }}", .{install.runtime}));
    const shimmed = (try runtimeExecutable(a, t_io, try a.print("{s}/script/wasmtime", .{install.root}), true)).?;
    try std.testing.expectEqualStrings(install.runtime, shimmed.path);
}

test "a copy is made and run by the Wasmtime that its key describes" {
    if (host_is_windows) return error.SkipZigTest;
    var install: TestInstall = undefined;
    try install.init();
    defer install.deinit();
    const a = install.arena.allocator();
    try install.tmp.dir.createDirPath(t_io, "bin");
    try install.tmp.dir.symLink(t_io, "../wasmtime", "bin/wasmtime", .{});
    const linked = try a.print("{s}/bin/wasmtime", .{install.root});

    const launch = prepareLaunch(a, t_io, linked, &TestInstall.run_args, install.wasm).?;
    launch.lock.close(t_io);
    try std.testing.expectEqualStrings(install.runtime, launch.executable);

    // Upgrades that finish while the old version is still compiling. The second
    // is undone again before the compile ends.
    for ([_][]const u8{
        "\nprintf x >> \"$0\"",
        "\nmv \"$0\" \"$0.old\"; cp \"$0.old\" \"$0\"; mv \"$0.old\" \"$0\"",
    }) |upgrade| {
        try install.writeRuntime(try a.print("{s}{s}", .{ fake_compile_script, upgrade }));
        const module = try install.module();
        try std.testing.expectError(error.Interrupted, module.compile(a, t_io));
        try std.testing.expectEqual(null, module.open(t_io));
    }
}

test "a file system mounted with noexec is detected" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const usual = try tmp.dir.createFile(t_io, "file", .{ .read = true });
    defer usual.close(t_io);
    try std.testing.expect(canExecuteFrom(usual));

    // Everyone can write to these, and Ubuntu or a container mounts one of them
    // with noexec.
    const mounts_file = Dir.openFileAbsolute(t_io, "/proc/self/mounts", .{}) catch return error.SkipZigTest;
    defer mounts_file.close(t_io);
    var mounts_buf: [4096]u8 = undefined;
    // Linux reports the size of this file as 0.
    var mounts_reader = mounts_file.readerStreaming(t_io, &mounts_buf);
    const mounts = try mounts_reader.interface.allocRemaining(std.testing.allocator, .unlimited);
    defer std.testing.allocator.free(mounts);
    var lines = std.mem.tokenizeScalar(u8, mounts, '\n');
    const noexec_dir = search: while (lines.next()) |line| {
        if (std.mem.indexOf(u8, line, "noexec") == null) continue;
        for ([_][]const u8{ "/run/lock", "/dev/shm" }) |dir| {
            if (std.mem.indexOf(u8, line, dir) != null) break :search dir;
        }
    } else return error.SkipZigTest;
    var random: [8]u8 = undefined;
    t_io.random(&random);
    var path_buf: [64]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "{s}/ghr-test-{x}", .{ noexec_dir, &random });
    const file = Dir.createFileAbsolute(t_io, path, .{ .read = true, .exclusive = true }) catch return error.SkipZigTest;
    defer Dir.deleteFileAbsolute(t_io, path) catch {};
    defer file.close(t_io);
    try std.testing.expect(!canExecuteFrom(file));
}

test "variables that change how Wasmtime compiles turn precompiling off" {
    const cases = [_]struct { []const u8, []const u8, bool }{
        .{ "GHR_PRECOMPILE", "0", false },
        .{ "GHR_PRECOMPILE", "1", true },
        .{ "WASMTIME_BACKTRACE_DETAILS", "1", false },
        .{ "WASMTIME_WASM_FUEL", "1000", false },
        .{ "wasmtime_optimize", "opt-level=0", false },
        .{ "WASMTIME_HOME", "/home/user/.wasmtime", true },
        .{ "WASMTIME_LOG", "info", true },
        .{ "PATH", "/usr/bin", true },
    };
    for (cases) |case| {
        var environ: std.process.Environ.Map = .init(std.testing.allocator);
        defer environ.deinit();
        try environ.put(case[0], case[1]);
        errdefer std.debug.print("{s}={s}\n", .{ case[0], case[1] });
        try std.testing.expectEqual(case[2], enabled(&environ));
    }
}

test "the CPU part of the key is stable" {
    var first: Sha256 = .init(.{});
    var second: Sha256 = .init(.{});
    try std.testing.expect(hashCpu(&first));
    try std.testing.expect(hashCpu(&second));
    try std.testing.expectEqual(first.finalResult(), second.finalResult());
}
