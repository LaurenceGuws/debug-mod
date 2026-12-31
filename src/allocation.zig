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
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .free = free, .resize = std.mem.Allocator.noResize, .remap = std.mem.Allocator.noRemap } };
    }
    // zig-audit: acknowledge anyopaque
    // reason: Zig allocator callbacks recover the exact live Tracker context.
    fn alloc(ctx: *anyopaque, n: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        // zig-audit: acknowledge ptr_cast
        // reason: This allocator vtable is used only with its owning Tracker.
        // zig-audit: acknowledge align_cast
        // reason: The original Tracker pointer provides the required alignment.
        const self: *Tracker = @ptrCast(@alignCast(ctx));
        const result = self.backing.rawAlloc(n, alignment, ra) orelse return null;
        self.live += n;
        self.peak = @max(self.peak, self.live);
        self.allocations += 1;
        return result;
    }
    // zig-audit: acknowledge anyopaque
    // reason: Zig allocator callbacks recover the exact live Tracker context.
    fn free(ctx: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, ra: usize) void {
        // zig-audit: acknowledge ptr_cast
        // reason: This allocator vtable is used only with its owning Tracker.
        // zig-audit: acknowledge align_cast
        // reason: The original Tracker pointer provides the required alignment.
        const self: *Tracker = @ptrCast(@alignCast(ctx));
        self.live -= bytes.len;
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
