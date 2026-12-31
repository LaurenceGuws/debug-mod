//! Bounded Linux PMU observations for one thread's user-mode execution.
const std = @import("std");
const linux = std.os.linux;

/// Portable Linux hardware events for normalized CPU work measurements.
pub const Event = enum(u32) {
    cycles = @backingInt(linux.PERF.COUNT.HW.CPU_CYCLES),
    instructions = @backingInt(linux.PERF.COUNT.HW.INSTRUCTIONS),
    cache_references = @backingInt(linux.PERF.COUNT.HW.CACHE_REFERENCES),
    cache_misses = @backingInt(linux.PERF.COUNT.HW.CACHE_MISSES),
    branches = @backingInt(linux.PERF.COUNT.HW.BRANCH_INSTRUCTIONS),
    branch_misses = @backingInt(linux.PERF.COUNT.HW.BRANCH_MISSES),
};

/// Preserve raw counts and PMU scheduling time alongside the scaled estimate.
pub const Reading = struct {
    raw: ?u64 = null,
    time_enabled_ns: ?u64 = null,
    time_running_ns: ?u64 = null,
    scaled: ?f64 = null,
    unavailable: ?[]const u8 = null,
};

/// Named observations from the same bounded workload interval.
pub const Measurement = std.enums.EnumFieldStruct(Event, Reading, null);

const KernelRead = extern struct {
    value: u64,
    time_enabled: u64,
    time_running: u64,
};

const Slot = union(enum) { fd: linux.fd_t, unavailable: []const u8 };

/// One measurement interval, owning at most six kernel descriptors.
pub const Counters = struct {
    slots: std.enums.EnumArray(Event, Slot),
    running: bool = true,

    /// Start user-mode events for one thread; tid zero selects the calling thread.
    pub fn begin(tid: linux.pid_t) !Counters {
        if (tid < 0) return error.InvalidThread;
        var self: Counters = .{
            .slots = .initFill(.{ .unavailable = "NotOpened" }),
        };
        for (std.enums.values(Event)) |event| {
            var attr: linux.perf_event_attr = .{
                .type = .HARDWARE,
                .config = @backingInt(event),
                // linux perf_event.h PERF_FORMAT_TOTAL_TIME_ENABLED and RUNNING
                .read_format = 0b11,
                .flags = .{ .disabled = true, .exclude_kernel = true, .exclude_hv = true },
            };
            const result = linux.perf_event_open(&attr, tid, -1, -1, linux.PERF.FLAG.FD_CLOEXEC);
            const err = linux.errno(result);
            self.slots.set(event, if (err == .SUCCESS) .{ .fd = @intCast(result) } else .{ .unavailable = @tagName(err) });
        }
        for (&self.slots.values) |*slot| switch (slot.*) {
            .fd => |fd| {
                const err = linux.errno(linux.ioctl(fd, linux.PERF.EVENT_IOC.ENABLE, 0));
                if (err != .SUCCESS) {
                    close(fd);
                    slot.* = .{ .unavailable = @tagName(err) };
                }
            },
            .unavailable => {},
        };
        return self;
    }

    /// Release every acquired descriptor, including after a failed observation.
    pub fn deinit(self: *Counters) void {
        for (self.slots.values) |slot| switch (slot) {
            .fd => |fd| close(fd),
            .unavailable => {},
        };
        self.* = undefined;
    }

    /// Stop each event before reading its exact kernel accounting record.
    pub fn finish(self: *Counters) !Measurement {
        std.debug.assert(self.running);
        for (self.slots.values) |slot| switch (slot) {
            .fd => |fd| {
                if (linux.errno(linux.ioctl(fd, linux.PERF.EVENT_IOC.DISABLE, 0)) != .SUCCESS) return error.CounterDisable;
            },
            .unavailable => {},
        };
        self.running = false;
        var result: Measurement = undefined;
        inline for (comptime std.enums.values(Event)) |event| {
            @field(result, @tagName(event)) = switch (self.slots.get(event)) {
                .unavailable => |reason| .{ .unavailable = reason },
                .fd => |fd| try read(fd),
            };
        }
        return result;
    }
};

fn close(fd: linux.fd_t) void {
    // zig-audit: acknowledge discard
    // reason: Linux retires the owned descriptor even on an interrupted close.
    _ = linux.close(fd);
}

fn read(fd: linux.fd_t) !Reading {
    var record: KernelRead = undefined;
    for (0..8) |_| {
        const bytes = std.mem.asBytes(&record);
        const count = linux.read(fd, bytes.ptr, bytes.len);
        switch (linux.errno(count)) {
            .INTR => continue,
            .SUCCESS => {
                if (count != bytes.len or record.time_running > record.time_enabled) return error.InvalidCounterRead;
                return .{
                    .raw = record.value,
                    .time_enabled_ns = record.time_enabled,
                    .time_running_ns = record.time_running,
                    .scaled = if (record.time_running == 0) null else @as(f64, @floatFromInt(record.value)) *
                        @as(f64, @floatFromInt(record.time_enabled)) / @as(f64, @floatFromInt(record.time_running)),
                    .unavailable = if (record.time_running == 0) "NotScheduled" else null,
                };
            },
            else => return error.CounterRead,
        }
    }
    return error.CounterInterrupted;
}

test "real PMU interval preserves counts and explicit unavailability" {
    var counters = try Counters.begin(0);
    defer counters.deinit();
    var rng = std.Random.DefaultPrng.init(42);
    var sum: u64 = 0;
    for (0..100_000) |_| sum +%= rng.random().int(u64);
    std.mem.doNotOptimizeAway(sum);
    const result = try counters.finish();
    if (result.cycles.scaled == null or result.instructions.scaled == null) {
        try std.testing.expect(result.cycles.unavailable != null or result.instructions.unavailable != null);
        return error.SkipZigTest;
    }
    try std.testing.expect(result.cycles.raw.? > 0);
    try std.testing.expect(result.instructions.raw.? > 0);
    try std.testing.expect(result.cycles.time_running_ns.? <= result.cycles.time_enabled_ns.?);
    try std.testing.expect(result.instructions.time_running_ns.? <= result.instructions.time_enabled_ns.?);
}
