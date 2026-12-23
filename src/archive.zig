const std = @import("std");

const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;

/// Validate that a file name is safe to create in a directory: no path traversal,
/// no absolute path, and no Windows drive letter. Archive entries have their own
/// checks, in `tarEntryPath` and `extractZip`.
pub fn isSafePath(name: []const u8) bool {
    if (name.len == 0) return false;
    if (name[0] == '/' or name[0] == '\\') return false;
    if (name.len >= 2 and name[1] == ':') return false;
    var it = std.mem.splitScalar(u8, name, '/');
    while (it.next()) |component| {
        if (std.mem.eql(u8, component, "..")) return false;
    }
    return true;
}

const host_is_windows = @import("builtin").target.os.tag == .windows;

pub fn extractZip(io: Io, dest_dir: Dir, file: *File) !void {
    const options: std.zip.ExtractOptions = .{ .allow_backslashes = true };
    var buf: [8192]u8 = undefined;
    var reader = file.reader(io, &buf);

    var name_buf: [Dir.max_path_bytes]u8 = undefined;
    var entries: std.zip.Iterator = try .init(&reader);
    while (try entries.next()) |entry| {
        // This refuses `..` and a leading `/`.
        const name = try entry.getFilename(&reader, &name_buf, options);
        if (host_is_windows and std.mem.indexOfScalar(u8, name, ':') != null) return error.UnsafeArchivePath;
        try refuseLinkedParent(io, dest_dir, name);
    }
    try std.zip.extract(dest_dir, &reader, options);
}

/// Fail when a directory above `path` in `dest_dir` is a link. `dest_dir` may
/// already have files in it, and extraction stays below it.
fn refuseLinkedParent(io: Io, dest_dir: Dir, path: []const u8) !void {
    var start: usize = 0;
    while (std.mem.indexOfScalarPos(u8, path, start, '/')) |end| : (start = end + 1) {
        const stat = dest_dir.statFile(io, path[0..end], .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return,
            else => return err,
        };
        if (stat.kind == .sym_link) return error.ArchivePathThroughSymLink;
    }
}

/// Approximate limit on the memory for a tar's symlinks, so that a small archive
/// cannot use it all up. It is enough for about 170,000 ordinary links.
const max_tar_link_memory = 64 * 1024 * 1024;

/// Extract a tar stream. Unlike `std.tar.extract`, this creates symlinks after
/// everything else, deepest first, so the order of the entries does not matter. An
/// archive with entries below one of its own links fails.
fn extractTar(
    allocator: std.mem.Allocator,
    io: Io,
    dest_dir: Dir,
    reader: *std.Io.Reader,
    strip_components: u32,
    max_link_memory: usize,
) !void {
    const Link = struct {
        path: []const u8,
        target: []const u8,

        fn deeperFirst(_: void, a: @This(), b: @This()) bool {
            return std.mem.countScalar(u8, a.path, '/') > std.mem.countScalar(u8, b.path, '/');
        }
    };
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var links: std.ArrayListUnmanaged(Link) = .empty;

    var name_buf: [Dir.max_path_bytes]u8 = undefined;
    var link_name_buf: [Dir.max_path_bytes]u8 = undefined;
    var path_buf: [Dir.max_path_bytes]u8 = undefined;
    var write_buf: [8192]u8 = undefined;
    var entries: std.tar.Iterator = .init(reader, .{
        .file_name_buffer = &name_buf,
        .link_name_buffer = &link_name_buf,
    });
    while (try entries.next()) |entry| {
        const path = try tarEntryPath(&path_buf, entry.name, strip_components, host_is_windows);
        if (path.len == 0) {
            // `./`, or a directory that `strip_components` removes.
            if (entry.kind == .directory) continue;
            return error.TarComponentsOutsideStrippedPrefix;
        }
        if (entry.kind != .sym_link) try refuseLinkedParent(io, dest_dir, path);
        switch (entry.kind) {
            .directory => try dest_dir.createDirPath(io, path),
            .file => {
                const executable = File.Permissions.has_executable_bit and entry.mode & 0o100 != 0;
                const options: Dir.CreateFileOptions = .{
                    .exclusive = true,
                    .permissions = if (executable) .executable_file else .default_file,
                };
                const file = dest_dir.createFile(io, path, options) catch |err| file: {
                    const parent = std.fs.path.dirnamePosix(path);
                    if (err != error.FileNotFound or parent == null) return err;
                    try dest_dir.createDirPath(io, parent.?);
                    break :file try dest_dir.createFile(io, path, options);
                };
                defer file.close(io);
                var writer = file.writer(io, &write_buf);
                try entries.streamRemaining(entry, &writer.interface);
                try writer.interface.flush();
            },
            .sym_link => {
                if (arena_state.queryCapacity() > max_link_memory) return error.TooManySymLinks;
                try links.append(arena, .{
                    .path = try arena.dupe(u8, path),
                    .target = try arena.dupe(u8, entry.link_name),
                });
            },
        }
    }

    std.mem.sort(Link, links.items, {}, Link.deeperFirst);
    for (links.items) |link| {
        try refuseLinkedParent(io, dest_dir, link.path);
        if (std.fs.path.dirnamePosix(link.path)) |parent| try dest_dir.createDirPath(io, parent);
        dest_dir.symLink(io, link.target, link.path, .{}) catch return error.UnableToCreateSymLink;
    }
}

/// Normalize a tar entry's name and remove `strip_components` leading parts. The
/// result is empty when nothing is left. Fails for an absolute path, and for `..`
/// that leaves the archive.
fn tarEntryPath(buf: []u8, name: []const u8, strip_components: u32, windows: bool) error{UnsafeArchivePath}![]const u8 {
    if (std.mem.startsWith(u8, name, "/")) return error.UnsafeArchivePath;
    // Windows also separates directories with `\`, and gives `:` a meaning.
    if (windows and std.mem.indexOfAny(u8, name, "\\:") != null) return error.UnsafeArchivePath;
    var len: usize = 0;
    var to_strip = strip_components;
    var parts = std.mem.tokenizeScalar(u8, name, '/');
    while (parts.next()) |part| {
        if (std.mem.eql(u8, part, ".")) continue;
        if (std.mem.eql(u8, part, "..")) {
            if (len == 0) return error.UnsafeArchivePath;
            len = std.mem.lastIndexOfScalar(u8, buf[0..len], '/') orelse 0;
            continue;
        }
        if (to_strip > 0) {
            to_strip -= 1;
            continue;
        }
        if (len + 1 + part.len > buf.len) return error.UnsafeArchivePath;
        if (len > 0) {
            buf[len] = '/';
            len += 1;
        }
        @memcpy(buf[len..][0..part.len], part);
        len += part.len;
    }
    return buf[0..len];
}

pub fn extractTarGz(allocator: std.mem.Allocator, io: Io, dest_dir: Dir, file: *File, strip_components: u32) !void {
    var file_buf: [8192]u8 = undefined;
    var file_reader = file.reader(io, &file_buf);
    var decompress_buf: [std.compress.flate.max_window_len]u8 = undefined;
    var decompress: std.compress.flate.Decompress = .init(
        &file_reader.interface,
        .gzip,
        &decompress_buf,
    );
    try extractTar(allocator, io, dest_dir, &decompress.reader, strip_components, max_tar_link_memory);
}

pub fn extractTarXz(allocator: std.mem.Allocator, io: Io, dest_dir: Dir, file: *File, strip_components: u32) !void {
    var file_buf: [8192]u8 = undefined;
    var file_reader = file.reader(io, &file_buf);
    const xz_buf = try allocator.alloc(u8, 8192);
    var xz_decompress = try std.compress.xz.Decompress.init(&file_reader.interface, allocator, xz_buf);
    defer xz_decompress.deinit();
    try extractTar(allocator, io, dest_dir, &xz_decompress.reader, strip_components, max_tar_link_memory);
}

fn extractTarZstReader(
    allocator: std.mem.Allocator,
    io: Io,
    dest_dir: Dir,
    reader: *std.Io.Reader,
    strip_components: u32,
) !void {
    const zstd_buf = try allocator.alloc(
        u8,
        std.compress.zstd.default_window_len + std.compress.zstd.block_size_max,
    );
    defer allocator.free(zstd_buf);
    var zstd_stream = std.compress.zstd.Decompress.init(reader, zstd_buf, .{});
    try extractTar(allocator, io, dest_dir, &zstd_stream.reader, strip_components, max_tar_link_memory);
}

pub fn extractTarZst(allocator: std.mem.Allocator, io: Io, dest_dir: Dir, file: *File, strip_components: u32) !void {
    var file_buf: [8192]u8 = undefined;
    var file_reader = file.reader(io, &file_buf);
    try extractTarZstReader(allocator, io, dest_dir, &file_reader.interface, strip_components);
}

fn writeStreamToFile(io: Io, dest_dir: Dir, out_name: []const u8, reader: *std.Io.Reader) !void {
    // Replace what is there, even if it is a link.
    dest_dir.deleteFile(io, out_name) catch |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    };
    var out_file = try dest_dir.createFile(io, out_name, .{ .exclusive = true });
    errdefer dest_dir.deleteFile(io, out_name) catch {};
    defer out_file.close(io);
    var out_buf: [8192]u8 = undefined;
    var file_writer = out_file.writer(io, &out_buf);
    _ = try reader.streamRemaining(&file_writer.interface);
    try file_writer.end();
}

pub fn extractWasmGz(io: Io, dest_dir: Dir, file: *File, out_name: []const u8) !void {
    var file_buf: [8192]u8 = undefined;
    var file_reader = file.reader(io, &file_buf);
    var decompress_buf: [std.compress.flate.max_window_len]u8 = undefined;
    var decompress: std.compress.flate.Decompress = .init(
        &file_reader.interface,
        .gzip,
        &decompress_buf,
    );
    try writeStreamToFile(io, dest_dir, out_name, &decompress.reader);
}

pub fn extractWasmXz(allocator: std.mem.Allocator, io: Io, dest_dir: Dir, file: *File, out_name: []const u8) !void {
    var file_buf: [8192]u8 = undefined;
    var file_reader = file.reader(io, &file_buf);
    const xz_buf = try allocator.alloc(u8, 8192);
    var xz_decompress = std.compress.xz.Decompress.init(&file_reader.interface, allocator, xz_buf) catch |err| {
        allocator.free(xz_buf);
        return err;
    };
    defer xz_decompress.deinit();
    try writeStreamToFile(io, dest_dir, out_name, &xz_decompress.reader);
}

pub fn extractWasmZst(allocator: std.mem.Allocator, io: Io, dest_dir: Dir, file: *File, out_name: []const u8) !void {
    var file_buf: [8192]u8 = undefined;
    var file_reader = file.reader(io, &file_buf);
    const zstd_buf = try allocator.alloc(
        u8,
        std.compress.zstd.default_window_len + std.compress.zstd.block_size_max,
    );
    defer allocator.free(zstd_buf);
    var zstd_stream = std.compress.zstd.Decompress.init(&file_reader.interface, zstd_buf, .{});
    try writeStreamToFile(io, dest_dir, out_name, &zstd_stream.reader);
}

fn parseDebMember(bytes: []const u8, member_name: []const u8) ![]const u8 {
    if (!std.mem.startsWith(u8, bytes, "!<arch>\n")) return error.InvalidDebArchive;

    var pos: usize = 8;
    while (pos + 60 <= bytes.len) {
        const header = bytes[pos .. pos + 60];
        if (header[0] == 0 and header[1] == 0) break;

        const name_field = std.mem.trimEnd(u8, header[0..16], " /");
        var name: []const u8 = name_field;
        var data_pos = pos + 60;

        if (std.mem.startsWith(u8, name_field, "#1/")) {
            const name_len = try std.fmt.parseUnsigned(usize, name_field[3..], 10);
            name = bytes[data_pos .. data_pos + name_len];
            data_pos += name_len;
        }

        const size = try std.fmt.parseUnsigned(usize, std.mem.trim(u8, header[48..58], " "), 10);
        if (std.mem.eql(u8, name, member_name)) {
            return bytes[data_pos .. data_pos + size];
        }

        pos = data_pos + size;
        if (size % 2 != 0) pos += 1;
    }

    return error.DebMemberNotFound;
}

pub fn extractDeb(allocator: std.mem.Allocator, io: Io, dest_dir: Dir, file: *File) !void {
    const stat = try file.stat(io);
    const bytes = try allocator.alloc(u8, @intCast(stat.size));
    defer allocator.free(bytes);

    var file_buf: [8192]u8 = undefined;
    var file_reader = file.reader(io, &file_buf);
    try file_reader.interface.readSliceAll(bytes);
    const data = try parseDebMember(bytes, "data.tar.zst");
    var in: std.Io.Reader = .fixed(data);
    try extractTarZstReader(allocator, io, dest_dir, &in, 0);
}

pub const Format = enum {
    zip,
    tar_gz,
    tar_xz,
    tar_zst,
    wasm_gz,
    wasm_xz,
    wasm_zst,
    deb,
    unknown,
};

const SuffixMapping = struct {
    suffix: []const u8,
    format: Format,
    is_bundle_archive: bool = false,
};

const suffix_mappings = [_]SuffixMapping{
    .{ .suffix = ".tar.zst", .format = .tar_zst, .is_bundle_archive = true },
    .{ .suffix = ".tzst", .format = .tar_zst, .is_bundle_archive = true },
    .{ .suffix = ".tar.xz", .format = .tar_xz, .is_bundle_archive = true },
    .{ .suffix = ".txz", .format = .tar_xz, .is_bundle_archive = true },
    .{ .suffix = ".tar.gz", .format = .tar_gz, .is_bundle_archive = true },
    .{ .suffix = ".tgz", .format = .tar_gz, .is_bundle_archive = true },
    .{ .suffix = ".zip", .format = .zip, .is_bundle_archive = true },
    .{ .suffix = ".wasm.zst", .format = .wasm_zst },
    .{ .suffix = ".wasm.xz", .format = .wasm_xz },
    .{ .suffix = ".wasm.gz", .format = .wasm_gz },
    .{ .suffix = ".deb", .format = .deb },
};

/// Detect archive format from a filename. Returns `.unknown` for anything
/// that isn't a recognised archive suffix (case-insensitive).
pub fn detectFormat(name: []const u8) Format {
    for (suffix_mappings) |m| {
        if (endsWithIgnoreCase(name, m.suffix)) return m.format;
    }
    return .unknown;
}

/// Strip a recognised bundle archive suffix (`.tar.zst`, `.tzst`, `.tar.xz`,
/// `.txz`, `.tar.gz`, `.tgz`, or `.zip`, case-insensitive) from `base`,
/// returning the stem before the suffix or `null` when none matches.
pub fn stripBundleArchiveSuffix(base: []const u8) ?[]const u8 {
    for (suffix_mappings) |m| {
        if (!m.is_bundle_archive) continue;
        if (endsWithIgnoreCase(base, m.suffix)) {
            return base[0 .. base.len - m.suffix.len];
        }
    }
    return null;
}

fn wasmDecompressedName(archive_path: []const u8, format: Format) ![]const u8 {
    const base = std.fs.path.basename(archive_path);
    const suffix_len: usize = switch (format) {
        .wasm_gz => ".gz".len,
        .wasm_xz => ".xz".len,
        .wasm_zst => ".zst".len,
        else => return error.UnknownArchiveFormat,
    };
    if (base.len <= suffix_len) return error.UnknownArchiveFormat;
    const out_name = base[0 .. base.len - suffix_len];
    if (!isSafePath(out_name)) return error.UnknownArchiveFormat;
    return out_name;
}

fn endsWithIgnoreCase(haystack: []const u8, suffix: []const u8) bool {
    if (haystack.len < suffix.len) return false;
    return std.ascii.eqlIgnoreCase(haystack[haystack.len - suffix.len ..], suffix);
}

pub const ExtractError = error{
    UnknownArchiveFormat,
} || std.mem.Allocator.Error || File.OpenError ||
    Dir.OpenError || Dir.CreateDirError;

/// Extract `archive_path` into `dest_dir` based on its filename suffix.
/// `strip_components` is honoured for tar archives (zip ignores it).
pub fn extractAuto(
    allocator: std.mem.Allocator,
    io: Io,
    dest_dir: Dir,
    archive_path: []const u8,
    strip_components: u32,
) !void {
    const format = detectFormat(archive_path);
    var file = try Dir.openFileAbsolute(io, archive_path, .{});
    defer file.close(io);
    switch (format) {
        .zip => try extractZip(io, dest_dir, &file),
        .tar_gz => try extractTarGz(allocator, io, dest_dir, &file, strip_components),
        .tar_xz => try extractTarXz(allocator, io, dest_dir, &file, strip_components),
        .tar_zst => try extractTarZst(allocator, io, dest_dir, &file, strip_components),
        .wasm_gz => try extractWasmGz(io, dest_dir, &file, try wasmDecompressedName(archive_path, format)),
        .wasm_xz => try extractWasmXz(allocator, io, dest_dir, &file, try wasmDecompressedName(archive_path, format)),
        .wasm_zst => try extractWasmZst(allocator, io, dest_dir, &file, try wasmDecompressedName(archive_path, format)),
        .deb => try extractDeb(allocator, io, dest_dir, &file),
        .unknown => return error.UnknownArchiveFormat,
    }
}

test "detectFormat recognises common archive suffixes" {
    try std.testing.expectEqual(Format.zip, detectFormat("foo.zip"));
    try std.testing.expectEqual(Format.zip, detectFormat("FOO.ZIP"));
    try std.testing.expectEqual(Format.tar_gz, detectFormat("foo.tar.gz"));
    try std.testing.expectEqual(Format.tar_gz, detectFormat("foo.TAR.GZ"));
    try std.testing.expectEqual(Format.tar_gz, detectFormat("foo.tgz"));
    try std.testing.expectEqual(Format.tar_gz, detectFormat("foo.TGZ"));
    try std.testing.expectEqual(Format.tar_xz, detectFormat("foo.tar.xz"));
    try std.testing.expectEqual(Format.tar_xz, detectFormat("foo.TAR.XZ"));
    try std.testing.expectEqual(Format.tar_xz, detectFormat("foo.txz"));
    try std.testing.expectEqual(Format.tar_xz, detectFormat("foo.TXZ"));
    try std.testing.expectEqual(Format.tar_zst, detectFormat("foo.tar.zst"));
    try std.testing.expectEqual(Format.tar_zst, detectFormat("foo.tzst"));
    try std.testing.expectEqual(Format.tar_zst, detectFormat("foo.TZST"));
    try std.testing.expectEqual(Format.tar_zst, detectFormat("foo.TAR.ZST"));
    try std.testing.expectEqual(Format.wasm_gz, detectFormat("foo.wasm.gz"));
    try std.testing.expectEqual(Format.wasm_gz, detectFormat("foo.WASM.GZ"));
    try std.testing.expectEqual(Format.wasm_xz, detectFormat("foo.wasm.xz"));
    try std.testing.expectEqual(Format.wasm_xz, detectFormat("foo.WASM.XZ"));
    try std.testing.expectEqual(Format.wasm_zst, detectFormat("foo.wasm.zst"));
    try std.testing.expectEqual(Format.wasm_zst, detectFormat("foo.WASM.ZST"));
    try std.testing.expectEqual(Format.deb, detectFormat("foo.deb"));
    try std.testing.expectEqual(Format.deb, detectFormat("FOO.DEB"));
    try std.testing.expectEqual(Format.unknown, detectFormat("foo.wasm"));
    try std.testing.expectEqual(Format.unknown, detectFormat("foo.exe"));
    try std.testing.expectEqual(Format.unknown, detectFormat("foo"));
    try std.testing.expectEqual(Format.unknown, detectFormat(""));
    try std.testing.expectEqual(Format.unknown, detectFormat("foo.tar"));

    try std.testing.expectEqualStrings("wazig", stripBundleArchiveSuffix("wazig.tar.zst").?);
    try std.testing.expectEqualStrings("wazig", stripBundleArchiveSuffix("wazig.tzst").?);
    try std.testing.expectEqualStrings("wazig", stripBundleArchiveSuffix("wazig.TZST").?);
    try std.testing.expectEqualStrings("wazig", stripBundleArchiveSuffix("wazig.tar.xz").?);
    try std.testing.expectEqualStrings("wazig", stripBundleArchiveSuffix("wazig.txz").?);
    try std.testing.expectEqualStrings("wazig", stripBundleArchiveSuffix("wazig.TXZ").?);
    try std.testing.expectEqualStrings("wazig", stripBundleArchiveSuffix("wazig.tar.gz").?);
    try std.testing.expectEqualStrings("wazig", stripBundleArchiveSuffix("wazig.tgz").?);
    try std.testing.expectEqualStrings("wazig", stripBundleArchiveSuffix("wazig.TGZ").?);
    try std.testing.expectEqualStrings("wazig", stripBundleArchiveSuffix("wazig.zip").?);
    try std.testing.expectEqualStrings("wazig", stripBundleArchiveSuffix("wazig.ZIP").?);
    try std.testing.expect(stripBundleArchiveSuffix("foo.deb") == null);
    try std.testing.expect(stripBundleArchiveSuffix("foo.wasm.zst") == null);
    try std.testing.expect(stripBundleArchiveSuffix("foo.tar") == null);
}

test "isSafePath rejects path traversal and absolute paths" {
    try std.testing.expect(isSafePath("foo/bar"));
    try std.testing.expect(isSafePath("foo"));
    try std.testing.expect(!isSafePath(""));
    try std.testing.expect(!isSafePath("/etc/passwd"));
    try std.testing.expect(!isSafePath("\\windows\\system32"));
    try std.testing.expect(!isSafePath("C:\\windows"));
    try std.testing.expect(!isSafePath("../escape"));
    try std.testing.expect(!isSafePath("foo/../escape"));
    try std.testing.expect(!isSafePath("foo/.."));
}

/// Create a tar.gz test fixture using the system tar command.
fn createTestTarGz(tmp: *std.testing.TmpDir, names: []const []const u8, contents: []const []const u8) !File {
    const tio = std.testing.io;
    for (names, contents) |name, content| {
        if (std.fs.path.dirname(name)) |parent| {
            tmp.dir.createDirPath(tio, parent) catch {};
        }
        var f = try tmp.dir.createFile(tio, name, .{ .permissions = .executable_file });
        try f.writeStreamingAll(tio, content);
        f.close(tio);
    }

    var argv = std.ArrayListUnmanaged([]const u8).empty;
    defer argv.deinit(std.testing.allocator);
    try argv.appendSlice(std.testing.allocator, &.{ "tar", "czf", "archive.tar.gz" });
    try argv.appendSlice(std.testing.allocator, names);

    var child = try std.process.spawn(tio, .{
        .argv = argv.items,
        .cwd = .{ .dir = tmp.dir },
    });
    _ = try child.wait(tio);

    for (names) |name| {
        tmp.dir.deleteFile(tio, name) catch {};
        if (std.fs.path.dirname(name)) |parent| {
            tmp.dir.deleteDir(tio, parent) catch {};
        }
    }

    return try tmp.dir.openFile(tio, "archive.tar.gz", .{});
}

fn createTestTarXz(tmp: *std.testing.TmpDir, names: []const []const u8, contents: []const []const u8) !File {
    const tio = std.testing.io;
    for (names, contents) |name, content| {
        if (std.fs.path.dirname(name)) |parent| {
            tmp.dir.createDirPath(tio, parent) catch {};
        }
        var f = try tmp.dir.createFile(tio, name, .{ .permissions = .executable_file });
        try f.writeStreamingAll(tio, content);
        f.close(tio);
    }

    var argv = std.ArrayListUnmanaged([]const u8).empty;
    defer argv.deinit(std.testing.allocator);
    try argv.appendSlice(std.testing.allocator, &.{ "tar", "cJf", "archive.tar.xz" });
    try argv.appendSlice(std.testing.allocator, names);

    // `tar cJf` shells out to `xz`. Skip the test when the platform lacks
    // either `tar` or `xz` so CI on Windows / minimal Linux images keeps
    // passing without false negatives.
    var child = std.process.spawn(tio, .{
        .argv = argv.items,
        .cwd = .{ .dir = tmp.dir },
    }) catch return error.SkipZigTest;
    const term = child.wait(tio) catch return error.SkipZigTest;
    if (term != .exited or term.exited != 0) return error.SkipZigTest;

    for (names) |name| {
        tmp.dir.deleteFile(tio, name) catch {};
        if (std.fs.path.dirname(name)) |parent| {
            tmp.dir.deleteDir(tio, parent) catch {};
        }
    }

    return try tmp.dir.openFile(tio, "archive.tar.xz", .{});
}

fn createTestTarZst(tmp: *std.testing.TmpDir, names: []const []const u8, contents: []const []const u8) !File {
    const tio = std.testing.io;
    for (names, contents) |name, content| {
        if (std.fs.path.dirname(name)) |parent| {
            tmp.dir.createDirPath(tio, parent) catch {};
        }
        var f = try tmp.dir.createFile(tio, name, .{ .permissions = .executable_file });
        try f.writeStreamingAll(tio, content);
        f.close(tio);
    }

    var argv = std.ArrayListUnmanaged([]const u8).empty;
    defer argv.deinit(std.testing.allocator);
    try argv.appendSlice(std.testing.allocator, &.{ "tar", "--zstd", "-cf", "archive.tar.zst" });
    try argv.appendSlice(std.testing.allocator, names);

    var child = std.process.spawn(tio, .{
        .argv = argv.items,
        .cwd = .{ .dir = tmp.dir },
    }) catch return error.SkipZigTest;
    const term = child.wait(tio) catch return error.SkipZigTest;
    if (term != .exited or term.exited != 0) return error.SkipZigTest;

    for (names) |name| {
        tmp.dir.deleteFile(tio, name) catch {};
        if (std.fs.path.dirname(name)) |parent| {
            tmp.dir.deleteDir(tio, parent) catch {};
        }
    }

    return try tmp.dir.openFile(tio, "archive.tar.zst", .{});
}

test "extractTarGz extracts files with correct contents" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var file = try createTestTarGz(&tmp, &.{ "myapp/README.md", "myapp/myapp" }, &.{ "readme\n", "#!/bin/sh\necho hello\n" });
    defer file.close(std.testing.io);

    try extractTarGz(std.testing.allocator, std.testing.io, tmp.dir, &file, 0);

    try std.testing.expect((try tmp.dir.statFile(std.testing.io, "myapp/README.md", .{})).kind == .file);
    try std.testing.expect((try tmp.dir.statFile(std.testing.io, "myapp/myapp", .{})).kind == .file);

    const content = try tmp.dir.readFileAlloc(std.testing.io, "myapp/README.md", std.testing.allocator, Io.Limit.limited(256));
    defer std.testing.allocator.free(content);
    try std.testing.expectEqualStrings("readme\n", content);
}

test "extractTarGz handles single file archive" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var file = try createTestTarGz(&tmp, &.{"tool"}, &.{"binary"});
    defer file.close(std.testing.io);

    try extractTarGz(std.testing.allocator, std.testing.io, tmp.dir, &file, 0);

    try std.testing.expect((try tmp.dir.statFile(std.testing.io, "tool", .{})).kind == .file);
}

const TestTarEntry = struct { name: []const u8, link: ?[]const u8 = null, data: []const u8 = "x" };

/// Extract an uncompressed tar with `entries` into `dest_dir`. A name that ends
/// in `/` is a directory.
fn tExtractTar(dest_dir: Dir, entries: []const TestTarEntry) !void {
    return tExtractTarLimited(dest_dir, entries, max_tar_link_memory);
}

fn tExtractTarLimited(dest_dir: Dir, entries: []const TestTarEntry, max_link_memory: usize) !void {
    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    for (entries) |entry| {
        var header: [512]u8 = @splat(0);
        @memcpy(header[0..entry.name.len], entry.name);
        const is_dir = std.mem.endsWith(u8, entry.name, "/");
        const data = if (entry.link != null or is_dir) "" else entry.data;
        _ = try std.fmt.bufPrint(header[100..108], "0000644\x00", .{});
        _ = try std.fmt.bufPrint(header[124..136], "{o:0>11}\x00", .{data.len});
        header[156] = if (entry.link != null) '2' else if (is_dir) '5' else '0';
        if (entry.link) |target| @memcpy(header[157..][0..target.len], target);
        @memcpy(header[257..265], "ustar\x0000");
        @memset(header[148..156], ' ');
        var checksum: u32 = 0;
        for (header) |byte| checksum += byte;
        _ = try std.fmt.bufPrint(header[148..156], "{o:0>6}\x00 ", .{checksum});
        try out.writer.writeAll(&header);
        try out.writer.writeAll(data);
        try out.writer.splatByteAll(0, (512 - data.len % 512) % 512);
    }
    try out.writer.splatByteAll(0, 1024);
    var reader: std.Io.Reader = .fixed(out.written());
    try extractTar(std.testing.allocator, std.testing.io, dest_dir, &reader, 0, max_link_memory);
}

test "a tar with entries below one of its own links fails" {
    if (host_is_windows) return error.SkipZigTest;
    const tio = std.testing.io;
    const archives = [_][]const TestTarEntry{
        &.{ .{ .name = "link", .link = "dir" }, .{ .name = "link/new" } },
        &.{ .{ .name = "link", .link = "dir" }, .{ .name = "link/new/" } },
        &.{ .{ .name = "link", .link = "dir" }, .{ .name = "link/new", .link = "x" } },
        &.{ .{ .name = "link/new", .link = "x" }, .{ .name = "link", .link = "dir" } },
        &.{ .{ .name = "a", .link = "dir" }, .{ .name = "b", .link = "a" }, .{ .name = "b/new" } },
        &.{ .{ .name = "LINK", .link = "dir" }, .{ .name = "link/new" } },
    };
    for (archives, 0..) |entries, i| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        try tmp.dir.createDirPath(tio, "dir");
        if (tExtractTar(tmp.dir, entries)) {
            // Only distinct names on a case-sensitive file system.
            try std.testing.expectEqual(archives.len - 1, i);
        } else |err| try std.testing.expectEqual(error.UnableToCreateSymLink, err);
        try std.testing.expectError(error.FileNotFound, tmp.dir.access(tio, "dir/new", .{ .follow_symlinks = false }));
    }
}

test "tar links work whatever the order of the entries" {
    if (host_is_windows) return error.SkipZigTest;
    const tio = std.testing.io;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tExtractTar(tmp.dir, &.{
        .{ .name = "bin/tool", .link = "../lib/current/tool" },
        .{ .name = "lib/current", .link = "v1" },
        .{ .name = "./lib/v1/" },
        .{ .name = "lib/v0/../v1/tool", .data = "tool" },
    });
    const tool = try tmp.dir.readFileAlloc(tio, "bin/tool", std.testing.allocator, .unlimited);
    defer std.testing.allocator.free(tool);
    try std.testing.expectEqualStrings("tool", tool);
}

test "extraction does not follow links that are already in the destination" {
    if (host_is_windows) return error.SkipZigTest;
    const tio = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(tio, "dest/sub");
    try tmp.dir.createDirPath(tio, "elsewhere");
    try tmp.dir.symLink(tio, "../elsewhere", "dest/link", .{});
    try tmp.dir.symLink(tio, "../../elsewhere", "dest/sub/link", .{});
    try tmp.dir.symLink(tio, "../elsewhere/new", "dest/tool.wasm", .{});
    var dest = try tmp.dir.openDir(tio, "dest", .{});
    defer dest.close(tio);

    for ([_]TestTarEntry{
        .{ .name = "link/new" },
        .{ .name = "link/new/" },
        .{ .name = "link/new", .link = "x" },
        .{ .name = "sub/link/a/new" },
    }) |entry| {
        try std.testing.expectError(error.ArchivePathThroughSymLink, tExtractTar(dest, &.{entry}));
    }
    for ([_][]const u8{ "link/new", "link/new/", "sub\\link\\new" }) |name| {
        try std.testing.expectError(error.ArchivePathThroughSymLink, tExtractZip(tmp.dir, dest, name));
    }
    var wasm: std.Io.Reader = .fixed("wasm");
    try writeStreamToFile(tio, dest, "tool.wasm", &wasm);
    try std.testing.expectEqual(.file, (try dest.statFile(tio, "tool.wasm", .{ .follow_symlinks = false })).kind);
    // A second one replaces the file.
    wasm = .fixed("newer");
    try writeStreamToFile(tio, dest, "tool.wasm", &wasm);
    try std.testing.expectEqual(5, (try dest.statFile(tio, "tool.wasm", .{})).size);
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(tio, "elsewhere/new", .{ .follow_symlinks = false }));

    // Adding to directories that are there already still works.
    try tExtractTar(dest, &.{.{ .name = "sub/from-tar" }});
    try tExtractZip(tmp.dir, dest, "sub/from-zip");
    try dest.access(tio, "sub/from-tar", .{});
    try dest.access(tio, "sub/from-zip", .{});
}

/// Extract a zip that holds an empty file or directory called `name`.
fn tExtractZip(tmp: Dir, dest_dir: Dir, name: []const u8) !void {
    const tio = std.testing.io;
    const bytes = try @import("release.zig").writeSingleEntryStoredZip(std.testing.allocator, name, "");
    defer std.testing.allocator.free(bytes);
    var file = try tmp.createFile(tio, "test.zip", .{ .read = true });
    defer file.close(tio);
    try file.writeStreamingAll(tio, bytes);
    try extractZip(tio, dest_dir, &file);
}

test "extractZip normalizes names and rejects unsafe ones" {
    const tio = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(tio, "dest");
    var dest = try tmp.dir.openDir(tio, "dest", .{});
    defer dest.close(tio);
    try tExtractZip(tmp.dir, dest, "a/b");
    try tExtractZip(tmp.dir, dest, "a\\c");
    try dest.access(tio, "a/b", .{});
    try dest.access(tio, "a/c", .{});
    for ([_][]const u8{ "/new", "../new", "a/../../new" }) |name| {
        try std.testing.expectError(error.ZipBadFilename, tExtractZip(tmp.dir, dest, name));
    }
    if (!host_is_windows) return;
    for ([_][]const u8{ "C:/ghr-test-new", "C:\\ghr-test-new", "C:new", "a:stream" }) |name| {
        try std.testing.expectError(error.UnsafeArchivePath, tExtractZip(tmp.dir, dest, name));
    }
}

test "a tar with too many links fails before it creates any" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const target: [90]u8 = @splat('t');
    const links: [200]TestTarEntry = @splat(.{ .name = "link", .link = &target });
    try std.testing.expectError(error.TooManySymLinks, tExtractTarLimited(tmp.dir, &links, 8 * 1024));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(std.testing.io, "link", .{ .follow_symlinks = false }));
}

test "tarEntryPath normalizes names and rejects unsafe ones" {
    var buf: [16]u8 = undefined;
    try std.testing.expectEqualStrings("a/b", try tarEntryPath(&buf, "./a//./b", 0, false));
    try std.testing.expectEqualStrings("b", try tarEntryPath(&buf, "a/b", 1, false));
    try std.testing.expectEqualStrings("", try tarEntryPath(&buf, "a/", 1, false));
    try std.testing.expectEqualStrings("a/c", try tarEntryPath(&buf, "a/b/../c", 0, false));
    try std.testing.expectEqualStrings("a\\b:c", try tarEntryPath(&buf, "a\\b:c", 0, false));
    for ([_][]const u8{ "/etc/passwd", "..", "../a", "a/../../b", "a-name-that-is-too-long" }) |name| {
        try std.testing.expectError(error.UnsafeArchivePath, tarEntryPath(&buf, name, 0, false));
    }
    for ([_][]const u8{ "..\\a", "a\\..\\..\\b", "C:\\a", "C:a", "a:stream" }) |name| {
        try std.testing.expectError(error.UnsafeArchivePath, tarEntryPath(&buf, name, 0, true));
    }
}

test "extractTarGz strips leading components" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var file = try createTestTarGz(&tmp, &.{ "myapp/bin/tool", "myapp/README.md" }, &.{ "exec", "readme" });
    defer file.close(std.testing.io);

    try extractTarGz(std.testing.allocator, std.testing.io, tmp.dir, &file, 1);

    try std.testing.expect((try tmp.dir.statFile(std.testing.io, "bin/tool", .{})).kind == .file);
    try std.testing.expect((try tmp.dir.statFile(std.testing.io, "README.md", .{})).kind == .file);
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(std.testing.io, "myapp", .{}));
}

test "extractTarXz extracts files with correct contents" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var file = try createTestTarXz(&tmp, &.{ "myapp/README.md", "myapp/myapp" }, &.{ "readme\n", "#!/bin/sh\necho hello\n" });
    defer file.close(std.testing.io);

    try extractTarXz(std.testing.allocator, std.testing.io, tmp.dir, &file, 0);

    try std.testing.expect((try tmp.dir.statFile(std.testing.io, "myapp/README.md", .{})).kind == .file);
    try std.testing.expect((try tmp.dir.statFile(std.testing.io, "myapp/myapp", .{})).kind == .file);

    const content = try tmp.dir.readFileAlloc(std.testing.io, "myapp/README.md", std.testing.allocator, Io.Limit.limited(256));
    defer std.testing.allocator.free(content);
    try std.testing.expectEqualStrings("readme\n", content);
}

test "extractAuto handles tar.zst archives and strips components" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var file = try createTestTarZst(
        &tmp,
        &.{ "wrap/bin/tool", "wrap/README.md" },
        &.{ "#!/bin/sh\necho hello\n", "readme\n" },
    );
    file.close(std.testing.io);

    var path_buf: [Dir.max_path_bytes]u8 = undefined;
    const archive_len = try tmp.dir.realPathFile(std.testing.io, "archive.tar.zst", &path_buf);
    const archive_abs = path_buf[0..archive_len];

    try extractAuto(std.testing.allocator, std.testing.io, tmp.dir, archive_abs, 1);

    try std.testing.expect((try tmp.dir.statFile(std.testing.io, "bin/tool", .{})).kind == .file);
    const content = try tmp.dir.readFileAlloc(
        std.testing.io,
        "README.md",
        std.testing.allocator,
        Io.Limit.limited(256),
    );
    defer std.testing.allocator.free(content);
    try std.testing.expectEqualStrings("readme\n", content);
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(std.testing.io, "wrap", .{}));
}

test "extractAuto dispatches on filename and strips components" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var file = try createTestTarGz(&tmp, &.{ "wrap/inner/tool", "wrap/inner/data.txt" }, &.{ "exec", "data" });
    file.close(std.testing.io);

    var path_buf: [Dir.max_path_bytes]u8 = undefined;
    const archive_len = try tmp.dir.realPathFile(std.testing.io, "archive.tar.gz", &path_buf);
    const archive_abs = path_buf[0..archive_len];

    try extractAuto(std.testing.allocator, std.testing.io, tmp.dir, archive_abs, 1);

    try std.testing.expect((try tmp.dir.statFile(std.testing.io, "inner/tool", .{})).kind == .file);
    try std.testing.expect((try tmp.dir.statFile(std.testing.io, "inner/data.txt", .{})).kind == .file);
}

test "extractAuto handles shortened .tgz archives" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var file = try createTestTarGz(&tmp, &.{ "wrap/bin/tool", "wrap/README.md" }, &.{ "exec", "readme\n" });
    file.close(std.testing.io);
    try tmp.dir.rename("archive.tar.gz", tmp.dir, "archive.tgz", std.testing.io);

    var path_buf: [Dir.max_path_bytes]u8 = undefined;
    const archive_len = try tmp.dir.realPathFile(std.testing.io, "archive.tgz", &path_buf);
    const archive_abs = path_buf[0..archive_len];

    try extractAuto(std.testing.allocator, std.testing.io, tmp.dir, archive_abs, 1);

    try std.testing.expect((try tmp.dir.statFile(std.testing.io, "bin/tool", .{})).kind == .file);
    try std.testing.expect((try tmp.dir.statFile(std.testing.io, "README.md", .{})).kind == .file);
}

test "extractAuto handles shortened .txz archives" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var file = try createTestTarXz(&tmp, &.{ "wrap/bin/tool", "wrap/README.md" }, &.{ "exec", "readme\n" });
    file.close(std.testing.io);
    try tmp.dir.rename("archive.tar.xz", tmp.dir, "archive.txz", std.testing.io);

    var path_buf: [Dir.max_path_bytes]u8 = undefined;
    const archive_len = try tmp.dir.realPathFile(std.testing.io, "archive.txz", &path_buf);
    const archive_abs = path_buf[0..archive_len];

    try extractAuto(std.testing.allocator, std.testing.io, tmp.dir, archive_abs, 1);

    try std.testing.expect((try tmp.dir.statFile(std.testing.io, "bin/tool", .{})).kind == .file);
    try std.testing.expect((try tmp.dir.statFile(std.testing.io, "README.md", .{})).kind == .file);
}

test "extractAuto handles shortened .tzst archives" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var file = try createTestTarZst(&tmp, &.{ "wrap/bin/tool", "wrap/README.md" }, &.{ "exec", "readme\n" });
    file.close(std.testing.io);
    try tmp.dir.rename("archive.tar.zst", tmp.dir, "archive.tzst", std.testing.io);

    var path_buf: [Dir.max_path_bytes]u8 = undefined;
    const archive_len = try tmp.dir.realPathFile(std.testing.io, "archive.tzst", &path_buf);
    const archive_abs = path_buf[0..archive_len];

    try extractAuto(std.testing.allocator, std.testing.io, tmp.dir, archive_abs, 1);

    try std.testing.expect((try tmp.dir.statFile(std.testing.io, "bin/tool", .{})).kind == .file);
    try std.testing.expect((try tmp.dir.statFile(std.testing.io, "README.md", .{})).kind == .file);
}

fn createTestDeb(tmp: *std.testing.TmpDir) !File {
    const tio = std.testing.io;

    try tmp.dir.createDirPath(tio, "usr/bin");
    try tmp.dir.createDirPath(tio, "usr/lib/azureauth");

    var tool = try tmp.dir.createFile(tio, "usr/bin/azureauth", .{ .permissions = .executable_file });
    try tool.writeStreamingAll(tio, "#!/bin/sh\n");
    tool.close(tio);

    var control = try tmp.dir.createFile(tio, "control", .{});
    try control.writeStreamingAll(tio, "Package: azureauth\nVersion: 1.0\nArchitecture: arm64\n\n");
    control.close(tio);

    var debian_binary = try tmp.dir.createFile(tio, "debian-binary", .{});
    try debian_binary.writeStreamingAll(tio, "2.0\n");
    debian_binary.close(tio);

    var argv = std.ArrayListUnmanaged([]const u8).empty;
    defer argv.deinit(std.testing.allocator);

    // Skip when the optional tar/zstd fixture tools are unavailable.
    try argv.appendSlice(std.testing.allocator, &.{ "tar", "--zstd", "-cf", "control.tar.zst", "control" });
    var child = std.process.spawn(tio, .{ .argv = argv.items, .cwd = .{ .dir = tmp.dir } }) catch return error.SkipZigTest;
    var term = child.wait(tio) catch return error.SkipZigTest;
    if (term != .exited or term.exited != 0) return error.SkipZigTest;
    tmp.dir.deleteFile(tio, "control") catch {};

    argv.items.len = 0;
    try argv.appendSlice(std.testing.allocator, &.{ "tar", "--zstd", "-cf", "data.tar.zst", "usr" });
    child = std.process.spawn(tio, .{ .argv = argv.items, .cwd = .{ .dir = tmp.dir } }) catch return error.SkipZigTest;
    term = child.wait(tio) catch return error.SkipZigTest;
    if (term != .exited or term.exited != 0) return error.SkipZigTest;

    argv.items.len = 0;
    // Debian uses GNU ar, not the host's library archive format.
    try argv.appendSlice(std.testing.allocator, &.{ "zig", "ar", "--format=gnu", "rcs", "archive.deb", "debian-binary", "control.tar.zst", "data.tar.zst" });
    child = try std.process.spawn(tio, .{ .argv = argv.items, .cwd = .{ .dir = tmp.dir } });
    term = try child.wait(tio);
    try std.testing.expect(term == .exited and term.exited == 0);

    return try tmp.dir.openFile(tio, "archive.deb", .{});
}

test "extractAuto handles .deb archives" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var file = try createTestDeb(&tmp);
    defer file.close(std.testing.io);

    var path_buf: [Dir.max_path_bytes]u8 = undefined;
    const archive_len = try tmp.dir.realPathFile(std.testing.io, "archive.deb", &path_buf);
    const archive_abs = path_buf[0..archive_len];

    try tmp.dir.createDirPath(std.testing.io, "extract");
    var extract_dir = try tmp.dir.openDir(std.testing.io, "extract", .{ .iterate = true });
    defer extract_dir.close(std.testing.io);

    try extractAuto(std.testing.allocator, std.testing.io, extract_dir, archive_abs, 0);

    try std.testing.expect((try extract_dir.statFile(std.testing.io, "usr/bin/azureauth", .{})).kind == .file);
    try std.testing.expect((try extract_dir.statFile(std.testing.io, "usr/lib/azureauth", .{})).kind == .directory);
}

test "extractAuto rejects unknown formats" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var f = try tmp.dir.createFile(std.testing.io, "blob.bin", .{});
    f.close(std.testing.io);

    var path_buf: [Dir.max_path_bytes]u8 = undefined;
    const abs_len = try tmp.dir.realPathFile(std.testing.io, "blob.bin", &path_buf);
    const abs = path_buf[0..abs_len];
    try std.testing.expectError(error.UnknownArchiveFormat, extractAuto(std.testing.allocator, std.testing.io, tmp.dir, abs, 0));
}

test "extractAuto decompresses .wasm.gz, .wasm.xz, and .wasm.zst to .wasm" {
    const wasm_magic = "\x00asm\x01\x00\x00\x00";
    const cases = [_]struct {
        filename: []const u8,
        expected_out: []const u8,
        payload: []const u8,
    }{
        .{
            .filename = "hello.wasm.gz",
            .expected_out = "hello.wasm",
            .payload = "\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\x63\x48\x2c\xce\x65\x64\x60\x60\x00\x00\xce\x33\x4b\x1c\x08\x00\x00\x00",
        },
        .{
            .filename = "mod.wasm.xz",
            .expected_out = "mod.wasm",
            .payload = "\xfd\x37\x7a\x58\x5a\x00\x00\x01\x69\x22\xde\x36\x02\x00\x21\x01\x16\x00\x00\x00\x74\x2f\xe5\xa3\x01\x00\x07\x00\x61\x73\x6d\x01\x00\x00\x00\x00\xce\x33\x4b\x1c\x00\x01\x1c\x08\x44\x60\x2a\xc8\x90\x42\x99\x0d\x01\x00\x00\x00\x00\x01\x59\x5a",
        },
        .{
            .filename = "plugin.wasm.zst",
            .expected_out = "plugin.wasm",
            .payload = "\x28\xb5\x2f\xfd\x20\x08\x41\x00\x00\x00\x61\x73\x6d\x01\x00\x00\x00",
        },
    };

    for (cases) |tc| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();

        var f = try tmp.dir.createFile(std.testing.io, tc.filename, .{});
        try f.writeStreamingAll(std.testing.io, tc.payload);
        f.close(std.testing.io);

        var path_buf: [Dir.max_path_bytes]u8 = undefined;
        const abs_len = try tmp.dir.realPathFile(std.testing.io, tc.filename, &path_buf);
        const abs = path_buf[0..abs_len];

        try extractAuto(std.testing.allocator, std.testing.io, tmp.dir, abs, 0);

        const content = try tmp.dir.readFileAlloc(
            std.testing.io,
            tc.expected_out,
            std.testing.allocator,
            Io.Limit.limited(64),
        );
        defer std.testing.allocator.free(content);
        try std.testing.expectEqualSlices(u8, wasm_magic, content);
    }
}
