//! Requested allocation accounting for a caller-owned allocator.
const std = @import("std");

/// Track requested Zig allocation bytes, excluding external-library heaps.
pub const Tracker = struct {
    backing: std.mem.Allocator,
    live: usize = 0,
    peak: usize = 0,
    allocations: usize = 0,
    frees: usize = 0,
    /// Borrow the tracker-wrapped Zig allocator.
    pub fn allocator(self: *Tracker) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .free = free, .resize = resize, .remap = remap } };
    }
    // zig-audit: acknowledge anyopaque
    // reason: Zig allocator callbacks recover the exact live Tracker context.
    fn context(ctx: *anyopaque) *Tracker {
        // zig-audit: acknowledge ptr_cast
        // reason: This allocator vtable is used only with its owning Tracker.
        // zig-audit: acknowledge align_cast
        // reason: The original Tracker pointer provides the required alignment.
        return @ptrCast(@alignCast(ctx));
    }
    fn update(self: *Tracker, before: usize, after: usize) void {
        std.debug.assert(before <= self.live);
        self.live = self.live - before + after;
        self.peak = @max(self.peak, self.live);
    }
    // zig-audit: acknowledge anyopaque
    // reason: Zig allocator callbacks recover the exact live Tracker context.
    fn alloc(ctx: *anyopaque, n: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self = context(ctx);
        const result = self.backing.rawAlloc(n, alignment, ra) orelse return null;
        self.update(0, n);
        self.allocations += 1;
        return result;
    }
    // zig-audit: acknowledge anyopaque
    // reason: Zig allocator callbacks recover the exact live Tracker context.
    fn resize(ctx: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, n: usize, ra: usize) bool {
        const self = context(ctx);
        if (!self.backing.rawResize(bytes, alignment, n, ra)) return false;
        self.update(bytes.len, n);
        return true;
    }
    // zig-audit: acknowledge anyopaque
    // reason: Zig allocator callbacks recover the exact live Tracker context.
    fn remap(ctx: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const self = context(ctx);
        const result = self.backing.rawRemap(bytes, alignment, n, ra) orelse return null;
        self.update(bytes.len, n);
        return result;
    }
    // zig-audit: acknowledge anyopaque
    // reason: Zig allocator callbacks recover the exact live Tracker context.
    fn free(ctx: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const self = context(ctx);
        self.update(bytes.len, 0);
        self.frees += 1;
        self.backing.rawFree(bytes, alignment, ra);
    }
};
test "tracking counts requested bytes and exact retirement with chosen allocator" {
    var tracker: Tracker = .{ .backing = std.testing.allocator };
    const allocator_ = tracker.allocator();
    const first = try allocator_.alloc(u8, 31);
    const second = try allocator_.alloc(u32, 7);
    try std.testing.expectEqual(@as(usize, 59), tracker.live);
    try std.testing.expectEqual(@as(usize, 59), tracker.peak);
    allocator_.free(first);
    allocator_.free(second);
    try std.testing.expectEqual(@as(usize, 0), tracker.live);
    try std.testing.expectEqual(@as(usize, 2), tracker.allocations);
    try std.testing.expectEqual(tracker.allocations, tracker.frees);
}

test "tracker preserves successful and rejected resize and remap" {
    var storage: [64]u8 = undefined;
    var backing = std.heap.FixedBufferAllocator.init(&storage);
    var tracker: Tracker = .{ .backing = backing.allocator() };
    const allocator = tracker.allocator();
    var bytes = try allocator.alloc(u8, 16);
    @memset(bytes, 42);
    try std.testing.expect(allocator.resize(bytes, 32));
    bytes = bytes.ptr[0..32];
    try std.testing.expectEqual(@as(usize, 32), tracker.live);
    try std.testing.expect(!allocator.resize(bytes, 65));
    try std.testing.expect(allocator.remap(bytes, 65) == null);
    try std.testing.expectError(error.OutOfMemory, allocator.alloc(u8, 33));
    try std.testing.expectEqual(@as(usize, 32), tracker.live);
    try std.testing.expectEqual(@as(usize, 32), tracker.peak);
    bytes = allocator.remap(bytes, 48) orelse return error.RemapUnexpectedlyFailed;
    try std.testing.expectEqual(@as(usize, 48), tracker.peak);
    try std.testing.expectEqual(@as(u8, 42), bytes[0]);
    bytes = allocator.remap(bytes, 8) orelse return error.RemapUnexpectedlyFailed;
    try std.testing.expectEqual(@as(usize, 8), tracker.live);
    allocator.free(bytes);
    try std.testing.expectEqual(@as(usize, 0), tracker.live);
    try std.testing.expectEqual(@as(usize, 48), tracker.peak);
    try std.testing.expectEqual(@as(usize, 1), tracker.allocations);
    try std.testing.expectEqual(tracker.allocations, tracker.frees);
    try std.testing.expectEqual(@as(usize, 0), backing.end_index);
}
