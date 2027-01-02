//! Bounded diagnostic observations, requested allocation tracking and evidence.
const std = @import("std");

/// Requested Zig allocation accounting.
pub const allocation = @import("allocation.zig");
/// Linux process and monotonic clocks.
pub const clock = @import("clock.zig");
/// File identities, snapshots and atomic JSON receipts.
pub const evidence = @import("evidence.zig");
/// Linux thread-scoped user-mode hardware counters.
pub const hardware_counters = @import("hardware_counters.zig");
/// Optional per-process Linux GPU observations.
pub const gpu = @import("gpu.zig");
/// Exact RGB capture observations.
pub const pixels = @import("pixels.zig");
/// Linux numeric process and descriptor observations.
pub const proc = @import("proc.zig");
/// Bounded process tree observations and stable CPU intervals.
pub const resources = @import("resources.zig");
/// Export completed typed trace spans.
pub const trace = @import("trace.zig");
/// Finite statistical summaries.
pub const statistics = @import("statistics.zig");

test {
    std.testing.refAllDecls(@This());
}
