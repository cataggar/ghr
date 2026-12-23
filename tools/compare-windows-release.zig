//! Check that a published Windows release matches a local rebuild.
//!
//! The published `ghr.exe` is Authenticode-signed, so it cannot equal an
//! unsigned rebuild. This takes it out of the release zip, removes the
//! signature, and requires every remaining byte to match.
//!
//! Usage: compare-windows-release <published.zip> <rebuilt.exe> <stripped.exe>
//!
//! Writes the published executable without its signature to <stripped.exe>,
//! prints a Markdown summary to stdout, and exits with 1 on a mismatch.

const std = @import("std");
const authenticode = @import("authenticode");

const Sha256 = std.crypto.hash.sha2.Sha256;
const max_input_size = std.Io.Limit.limited(256 * 1024 * 1024);
const max_listed_differences = 200;

pub fn main(init: std.process.Init) !u8 {
    var arena = std.heap.ArenaAllocator.init(init.gpa);
    defer arena.deinit();
    const allocator = arena.allocator();
    const args = try init.minimal.args.toSlice(allocator);
    if (args.len != 4) {
        std.log.err("usage: compare-windows-release <published.zip> <rebuilt.exe> <stripped.exe>", .{});
        return 2;
    }

    const cwd = std.Io.Dir.cwd();
    const published_zip = try cwd.readFileAlloc(init.io, args[1], allocator, max_input_size);
    const rebuilt = try cwd.readFileAlloc(init.io, args[2], allocator, max_input_size);
    const exe_name = try std.fmt.allocPrint(allocator, "{s}/bin/ghr.exe", .{std.fs.path.stem(args[1])});
    const stripped = try stripPublishedExe(allocator, published_zip, exe_name);
    try cwd.writeFile(init.io, .{ .sub_path = args[3], .data = stripped });

    var stdout_buffer: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(init.io, &stdout_buffer);
    const matches = try report(&stdout.interface, stripped, rebuilt);
    try stdout.interface.flush();
    return if (matches) 0 else 1;
}

/// Return the executable `exe_name`, which must be the only PE file in the
/// release zip, without its signature.
fn stripPublishedExe(allocator: std.mem.Allocator, zip: []const u8, exe_name: []const u8) ![]u8 {
    var entries: std.array_list.Managed(authenticode.PeEntryResult) = .init(allocator);
    defer {
        for (entries.items) |entry| allocator.free(entry.bytes);
        entries.deinit();
    }
    try authenticode.walkZipPes(allocator, zip, &entries);
    if (entries.items.len != 1) return error.ExpectedOneExecutable;
    if (!std.mem.eql(u8, entries.items[0].name, exe_name)) return error.UnexpectedExecutableName;

    const exe = entries.items[0].bytes;
    const stripped = (try authenticode.stripAuthenticodeIntoBuffer(allocator, exe)).bytes;
    errdefer allocator.free(stripped);
    // Stripping drops everything from the certificate table on, and allows a few
    // bytes of padding after the table. Those would go unnoticed here.
    const image = try authenticode.parsePe(exe);
    if (@as(u64, image.cert_table_offset) + image.cert_table_size != exe.len)
        return error.DataAfterSignature;
    return stripped;
}

fn report(w: *std.Io.Writer, stripped: []const u8, rebuilt: []const u8) !bool {
    try w.writeAll("| | sha256 | bytes |\n|---|---|---|\n");
    for ([_]struct { []const u8, []const u8 }{
        .{ "published, signature removed", stripped },
        .{ "rebuilt", rebuilt },
    }) |row| {
        var digest: [Sha256.digest_length]u8 = undefined;
        Sha256.hash(row[1], &digest, .{});
        try w.print("| {s} | `{x}` | {d} |\n", .{ row[0], &digest, row[1].len });
    }
    if (std.mem.eql(u8, stripped, rebuilt)) {
        try w.writeAll("\nReproducible.\n");
        return true;
    }

    try w.writeAll("\n**Mismatch.** First differing bytes:\n\n```\n    offset  published  rebuilt\n");
    var listed: usize = 0;
    for (stripped[0..@min(stripped.len, rebuilt.len)], 0..) |byte, offset| {
        if (byte == rebuilt[offset]) continue;
        if (listed == max_listed_differences) {
            try w.writeAll("...\n");
            break;
        }
        try w.print("0x{x:0>8}         {x:0>2}       {x:0>2}\n", .{ offset, byte, rebuilt[offset] });
        listed += 1;
    }
    if (listed == 0) try w.writeAll("none; one file is a prefix of the other\n");
    try w.writeAll("```\n");
    return false;
}

const test_exe_len = 0x58 + 240;

/// A minimal PE32+ image: headers only, plus one byte that tests can change.
fn testExe(marker: u8) [test_exe_len]u8 {
    var exe: [test_exe_len]u8 = @splat(0);
    exe[0..2].* = "MZ".*;
    exe[0x3C] = 0x40;
    exe[0x40..0x44].* = "PE\x00\x00".*;
    std.mem.writeInt(u16, exe[0x54..0x56], 240, .little); // SizeOfOptionalHeader
    std.mem.writeInt(u16, exe[0x58..0x5A], 0x20B, .little); // PE32+
    std.mem.writeInt(u32, exe[0xC4..0xC8], 16, .little); // NumberOfRvaAndSizes
    exe[0x74] = marker;
    return exe;
}

/// `testExe` with the parts that signing adds: a certificate table, its data
/// directory entry, and a checksum.
fn testSignedExe(marker: u8) [test_exe_len + 16]u8 {
    var exe = testExe(marker) ++ @as([16]u8, @splat(0));
    std.mem.writeInt(u32, exe[0x98..0x9C], 0xDEADBEEF, .little); // CheckSum
    std.mem.writeInt(u32, exe[0xE8..0xEC], test_exe_len, .little);
    std.mem.writeInt(u32, exe[0xEC..0xF0], 16, .little);
    std.mem.writeInt(u32, exe[test_exe_len..][0..4], 16, .little); // WIN_CERTIFICATE.dwLength
    return exe;
}

fn testZip(allocator: std.mem.Allocator, names: []const []const u8, data: []const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    const w = &out.writer;
    const size: u32 = @intCast(data.len);
    var directory: std.Io.Writer.Allocating = .init(allocator);
    defer directory.deinit();
    for (names) |name| {
        const name_len: u16 = @intCast(name.len);
        const offset: u32 = @intCast(out.written().len);
        try w.writeStruct(std.zip.LocalFileHeader{
            .signature = std.zip.local_file_header_sig,
            .version_needed_to_extract = 20,
            .flags = @bitCast(@as(u16, 0)),
            .compression_method = .store,
            .last_modification_time = 0,
            .last_modification_date = 0,
            .crc32 = 0,
            .compressed_size = size,
            .uncompressed_size = size,
            .filename_len = name_len,
            .extra_len = 0,
        }, .little);
        try w.writeAll(name);
        try w.writeAll(data);
        try directory.writer.writeStruct(std.zip.CentralDirectoryFileHeader{
            .signature = std.zip.central_file_header_sig,
            .version_made_by = 20,
            .version_needed_to_extract = 20,
            .flags = @bitCast(@as(u16, 0)),
            .compression_method = .store,
            .last_modification_time = 0,
            .last_modification_date = 0,
            .crc32 = 0,
            .compressed_size = size,
            .uncompressed_size = size,
            .filename_len = name_len,
            .extra_len = 0,
            .comment_len = 0,
            .disk_number = 0,
            .internal_file_attributes = 0,
            .external_file_attributes = 0,
            .local_file_header_offset = offset,
        }, .little);
        try directory.writer.writeAll(name);
    }
    const directory_offset: u32 = @intCast(out.written().len);
    try w.writeAll(directory.written());
    try w.writeStruct(std.zip.EndRecord{
        .signature = std.zip.end_record_sig,
        .disk_number = 0,
        .central_directory_disk_number = 0,
        .record_count_disk = @intCast(names.len),
        .record_count_total = @intCast(names.len),
        .central_directory_size = @intCast(directory.written().len),
        .central_directory_offset = directory_offset,
        .comment_len = 0,
    }, .little);
    return out.toOwnedSlice();
}

test "a signed release matches only the executable it was built from" {
    const allocator = std.testing.allocator;
    const zip = try testZip(allocator, &.{ "ghr-1/README.md", "ghr-1/bin/ghr.exe" }, &testSignedExe(1));
    defer allocator.free(zip);
    const stripped = try stripPublishedExe(allocator, zip, "ghr-1/bin/ghr.exe");
    defer allocator.free(stripped);

    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    try std.testing.expect(try report(&out.writer, stripped, &testExe(1)));
    try std.testing.expect(!try report(&out.writer, stripped, &testExe(2)));
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "0x00000074         01       02\n") != null);
    try std.testing.expect(!try report(&out.writer, stripped, &(testExe(1) ++ [_]u8{0})));
}

test "a release zip must hold exactly one signed executable, at the expected path" {
    const allocator = std.testing.allocator;
    for ([_]struct { []const []const u8, []const u8, anyerror }{
        .{ &.{"ghr-1/README.md"}, &testSignedExe(1), error.ExpectedOneExecutable },
        .{ &.{ "ghr-1/bin/ghr.exe", "ghr-1/bin/other.exe" }, &testSignedExe(1), error.ExpectedOneExecutable },
        .{ &.{"ghr-1/ghr.exe"}, &testSignedExe(1), error.UnexpectedExecutableName },
        .{ &.{"ghr-1/bin/ghr.exe"}, &testExe(1), error.NotSigned },
        .{ &.{"ghr-1/bin/ghr.exe"}, &(testSignedExe(1) ++ [_]u8{1}), error.DataAfterSignature },
    }) |case| {
        const zip = try testZip(allocator, case[0], case[1]);
        defer allocator.free(zip);
        try std.testing.expectError(case[2], stripPublishedExe(allocator, zip, "ghr-1/bin/ghr.exe"));
    }
}
