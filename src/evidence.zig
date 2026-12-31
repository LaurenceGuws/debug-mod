//! File identity, immutable executable snapshots and typed evidence.
const std = @import("std");
const Io = std.Io;
const Sha256 = std.crypto.hash.sha2.Sha256;

/// Hex-encoded SHA-256 digest.
pub const Hash = [64]u8;

/// Digest a finite in-memory payload.
pub fn hash(bytes: []const u8) Hash {
    var hash_bytes: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(bytes, &hash_bytes, .{});
    return std.fmt.bytesToHex(hash_bytes, .lower);
}

/// Stream a file smaller than 512 MiB into a SHA-256 digest.
pub fn digest(io: Io, dir: Io.Dir, path: []const u8) !Hash {
    return digestBelow(io, dir, path, 512 * 1024 * 1024);
}

/// Stream a file strictly smaller than the caller's byte limit.
pub fn digestBelow(io: Io, dir: Io.Dir, path: []const u8, limit: usize) !Hash {
    const file = try dir.openFile(io, path, .{});
    defer file.close(io);
    var buffer: [65536]u8 = undefined;
    var reader = file.readerStreaming(io, &.{});
    var hasher = Sha256.init(.{});
    var remaining = limit;
    while (remaining != 0) {
        const chunk = buffer[0..@min(buffer.len, remaining)];
        const len = try reader.interface.readSliceShort(chunk);
        remaining -= len;
        hasher.update(buffer[0..len]);
        if (len < chunk.len) return std.fmt.bytesToHex(hasher.finalResult(), .lower);
    }
    return error.FileTooLarge;
}

/// Atomically replace a typed JSON evidence file.
// zig-audit: acknowledge anytype
// reason: Evidence schemas are typed at each owning caller.
pub fn dump(io: Io, dir: Io.Dir, path: []const u8, value: anytype) !void {
    const a = std.heap.page_allocator;
    const bytes = try std.json.Stringify.valueAlloc(a, value, .{ .whitespace = .indent_2 });
    defer a.free(bytes);
    var file = try dir.createFileAtomic(io, path, .{ .replace = true });
    defer file.deinit(io);
    try file.file.writeStreamingAll(io, bytes);
    try file.file.writeStreamingAll(io, "\n");
    try file.replace(io);
}

/// Exact copied executable identity for comparison with the caller's source.
pub const BinaryIdentity = struct { sha256: Hash, bytes: u64, source: []const u8 };
/// Frozen executable path and immutable measured identity.
pub const FrozenBinary = struct { path: []const u8, identity: BinaryIdentity };

/// Create and resolve a new evidence directory using the caller's arena.
pub fn freshDirectory(io: Io, a: std.mem.Allocator, parent: []const u8, requested: ?[]const u8) ![]const u8 {
    const cwd = Io.Dir.cwd();
    if (requested) |path| {
        if (std.fs.path.dirname(path)) |directory| try cwd.createDirPath(io, directory);
        try cwd.createDir(io, path, .fromMode(0o700));
        return cwd.realPathFileAlloc(io, path, a);
    }
    try cwd.createDirPath(io, parent);
    var random: [12]u8 = undefined;
    io.random(&random);
    const name = try std.fmt.allocPrint(a, "{s}/run-{s}", .{ parent, std.fmt.bytesToHex(random, .lower) });
    try cwd.createDir(io, name, .fromMode(0o700));
    return cwd.realPathFileAlloc(io, name, a);
}

/// Freeze one executable by content with arena-owned paths and exact source identity.
pub fn freezeBinary(io: Io, a: std.mem.Allocator, output: Io.Dir, output_path: []const u8, original: []const u8, dest: []const u8) !FrozenBinary {
    const cwd = Io.Dir.cwd();
    const source = try cwd.realPathFileAlloc(io, original, a);
    try cwd.access(io, source, .{ .execute = true });
    const meta = try cwd.statFile(io, source, .{});
    if (meta.kind != .file) return error.InvalidExecutable;
    const expected = try digest(io, cwd, source);
    const in = try cwd.openFile(io, source, .{});
    defer in.close(io);
    var out = try output.createFileAtomic(io, dest, .{ .permissions = .fromMode(0o700) });
    defer out.deinit(io);
    var hasher = Sha256.init(.{});
    var buffer: [65536]u8 = undefined;
    var copied: u64 = 0;
    while (copied < meta.size) {
        const count = try in.readStreaming(io, &.{buffer[0..@min(buffer.len, meta.size - copied)]});
        if (count == 0) return error.ExecutableChanged;
        try out.file.writeStreamingAll(io, buffer[0..count]);
        hasher.update(buffer[0..count]);
        copied += count;
    }
    if (in.readStreaming(io, &.{buffer[0..1]})) |_| {
        return error.ExecutableChanged;
    } else |err| switch (err) {
        error.EndOfStream => {},
        else => return err,
    }
    const actual = std.fmt.bytesToHex(hasher.finalResult(), .lower);
    if (!std.mem.eql(u8, &expected, &actual)) return error.ExecutableChanged;
    const path = try std.fs.path.join(a, &.{ output_path, dest });
    try out.link(io);
    return .{ .identity = .{ .sha256 = actual, .bytes = copied, .source = source }, .path = path };
}

test "streaming identity observes the exact exclusive limit across chunks" {
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const bytes: [65537]u8 = @splat(97);
    try temp.dir.writeFile(io, .{ .sub_path = "sample", .data = &bytes });
    for ([_]usize{ 0, 1, 65536, bytes.len }) |limit| {
        try std.testing.expectError(error.FileTooLarge, digestBelow(io, temp.dir, "sample", limit));
    }
    try std.testing.expectEqual(hash(&bytes), try digestBelow(io, temp.dir, "sample", bytes.len + 1));
}

test "atomic evidence replacement and exclusive executable snapshots" {
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try dump(io, temp.dir, "receipt.json", .{ .value = @as(u32, 1) });
    try dump(io, temp.dir, "receipt.json", .{ .value = @as(u32, 2) });
    const json = try temp.dir.readFileAlloc(io, "receipt.json", a, .limited(128));
    try std.testing.expectEqualStrings("{\n  \"value\": 2\n}\n", json);
    const file = try temp.dir.createFile(io, "source", .{ .permissions = .fromMode(0o700) });
    defer file.close(io);
    try file.writeStreamingAll(io, "executable bytes");
    const root = try temp.dir.realPathFileAlloc(io, ".", a);
    const source = try std.fs.path.join(a, &.{ root, "source" });
    const frozen = try freezeBinary(io, a, temp.dir, root, source, "snapshot");
    try std.testing.expectEqual(hash("executable bytes"), frozen.identity.sha256);
    try std.testing.expectEqual(@as(u64, 16), frozen.identity.bytes);
    try std.testing.expectEqual(frozen.identity.sha256, try digest(io, temp.dir, "snapshot"));
    try std.testing.expectError(error.PathAlreadyExists, freezeBinary(io, a, temp.dir, root, source, "snapshot"));
    try std.testing.expectEqual(frozen.identity.sha256, try digest(io, temp.dir, "snapshot"));
}
