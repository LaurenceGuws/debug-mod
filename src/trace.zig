//! Export caller-owned typed spans as Perfetto-compatible trace events.
const std = @import("std");
const Io = std.Io;

/// A completed, monotonic observation. The caller owns the storage and tag vocabulary.
pub fn Span(comptime Tag: type) type {
    if (@typeInfo(Tag) != .@"enum") @compileError("trace tags must be an enum");
    return struct {
        tag: Tag,
        sequence: u32,
        start_ns: u64,
        end_ns: u64,
    };
}

/// Write a complete trace exclusively after the observed work has retired.
/// Timestamps in the trace format are relative microseconds; exact ns remain in args.
pub fn writeFile(comptime Tag: type, io: Io, dir: Io.Dir, path: []const u8, pid: u32, tid: u32, spans: []const Span(Tag)) !void {
    var origin: u64 = if (spans.len == 0) 0 else spans[0].start_ns;
    for (spans) |span| {
        if (span.end_ns < span.start_ns) return error.InvalidTraceSpan;
        origin = @min(origin, span.start_ns);
    }
    var atomic = try dir.createFileAtomic(io, path, .{ .permissions = .fromMode(0o600) });
    defer atomic.deinit(io);
    var buffer: [4096]u8 = undefined;
    var stream = atomic.file.writerStreaming(io, &buffer);
    var json: std.json.Stringify = .{ .writer = &stream.interface };
    try json.beginObject();
    try json.objectField("traceEvents");
    try json.beginArray();
    for (spans) |span| {
        try json.write(.{
            .name = @tagName(span.tag),
            .ph = "X",
            .pid = pid,
            .tid = tid,
            .ts = @as(f64, @floatFromInt(span.start_ns - origin)) / 1000,
            .dur = @as(f64, @floatFromInt(span.end_ns - span.start_ns)) / 1000,
            .args = .{ .sequence = span.sequence, .start_ns = span.start_ns, .end_ns = span.end_ns },
        });
    }
    try json.endArray();
    try json.endObject();
    try stream.interface.flush();
    try atomic.link(io);
}

test "trace contains exact typed span identities and relative times" {
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const Tag = enum { draw, submit };
    const items = [_]Span(Tag){
        .{ .tag = .draw, .sequence = 3, .start_ns = 80_125, .end_ns = 90_500 },
        .{ .tag = .submit, .sequence = 3, .start_ns = 90_500, .end_ns = 94_750 },
    };
    try writeFile(Tag, io, temp.dir, "trace.json", 12, 12, &items);
    const a = std.testing.allocator;
    const bytes = try temp.dir.readFileAlloc(io, "trace.json", a, .limited(2048));
    defer a.free(bytes);
    const Args = struct { sequence: u32, start_ns: u64, end_ns: u64 };
    const Event = struct { name: []const u8, ph: []const u8, pid: u32, tid: u32, ts: f64, dur: f64, args: Args };
    const parsed = try std.json.parseFromSlice(struct { traceEvents: []Event }, a, bytes, .{});
    defer parsed.deinit();
    const events = parsed.value.traceEvents;
    try std.testing.expectEqual(@as(usize, 2), events.len);
    try std.testing.expectEqualStrings("draw", events[0].name);
    try std.testing.expectEqualStrings("X", events[0].ph);
    try std.testing.expectEqual(@as(u32, 12), events[0].pid);
    try std.testing.expectEqual(@as(f64, 0), events[0].ts);
    try std.testing.expectEqual(@as(f64, 10.375), events[0].dur);
    try std.testing.expectEqual(@as(f64, 10.375), events[1].ts);
    try std.testing.expectEqual(@as(f64, 4.25), events[1].dur);
    try std.testing.expectEqual(@as(u64, 94_750), events[1].args.end_ns);
    try std.testing.expectError(error.PathAlreadyExists, writeFile(Tag, io, temp.dir, "trace.json", 12, 12, &items));
    var invalid = items;
    invalid[0].end_ns = invalid[0].start_ns - 1;
    try std.testing.expectError(error.InvalidTraceSpan, writeFile(Tag, io, temp.dir, "invalid.json", 12, 12, &invalid));
    try std.testing.expectError(error.FileNotFound, temp.dir.access(io, "invalid.json", .{}));
}
