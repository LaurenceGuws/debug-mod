//! Finite sample distributions.
const std = @import("std");

/// Min, median and max of observed finite samples.
pub const Distribution = struct { median: f64, min: f64, max: f64 };
/// Sort and summarize a nonempty caller-owned measurement slice.
pub fn distribution(values: []f64) Distribution {
    std.debug.assert(values.len > 0);
    for (values) |value| std.debug.assert(std.math.isFinite(value));
    std.mem.sort(f64, values, {}, std.sort.asc(f64));
    const middle = values.len / 2;
    return .{ .median = if (values.len % 2 == 0) (values[middle - 1] + values[middle]) / 2 else values[middle], .min = values[0], .max = values[values.len - 1] };
}
test "even repetitions report the actual median" {
    var values = [_]f64{ 9, 1, 3, 5 };
    try std.testing.expectEqual(Distribution{ .median = 4, .min = 1, .max = 9 }, distribution(&values));
}
