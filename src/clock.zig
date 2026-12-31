//! Nanosecond observations of Linux clocks.
const linux = @import("std").os.linux;

/// Sample the requested monotonic or process CPU clock in nanoseconds.
pub fn now(id: linux.clockid_t) !u64 {
    var ts: linux.timespec = undefined;
    if (linux.errno(linux.clock_gettime(id, &ts)) != .SUCCESS) return error.Clock;
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}
