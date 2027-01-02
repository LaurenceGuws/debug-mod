//! Linux per-process GPU counters. No process discovery, waiting or rate policy.
const std = @import("std");
const proc = @import("proc.zig");
const clock = @import("clock.zig");
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

/// One DRM file description, even when a process holds duplicate descriptors.
pub const Client = struct {
    driver: []const u8,
    pci: ?[]const u8,
    client_id: u64,
    engines_ns: proc.Counters = .{},
    resident_bytes: proc.Counters = .{},
};

/// Latest driver observation, not a cumulative counter or a device-wide percentage.
pub const Utilization = struct {
    timestamp_us: u64,
    sm_percent: u32,
    memory_activity_percent: u32,
};

/// Device UUID is stable across driver enumeration order.
pub const Nvidia = struct {
    uuid: []const u8,
    framebuffer_bytes: ?u64,
    utilization: ?Utilization,
};

/// Receipt strings and collections belong to the caller's arena.
pub const Snapshot = struct {
    drm: []const Client = &.{},
    nvidia: []const Nvidia = &.{},
    partial: bool = false,
    nvml_error: ?[]const u8 = null,
};

fn number(value: []const u8) !u64 {
    if (value.len == 0 or value.len > 20) return error.InvalidCounter;
    for (value) |c| if (!std.ascii.isDigit(c)) return error.InvalidCounter;
    return std.fmt.parseInt(u64, value, 10);
}

fn amount(value: []const u8, is_time: bool) !u64 {
    var fields = std.mem.tokenizeAny(u8, value, " \t");
    const raw = try number(fields.next() orelse return error.InvalidCounter);
    const unit = fields.next() orelse "";
    if (fields.next() != null) return error.InvalidCounter;
    if (is_time) return if (eql(u8, unit, "ns")) raw else error.InvalidUnit;
    if (unit.len == 0 or eql(u8, unit, "B")) return raw;
    const factor: u64 = if (eql(u8, unit, "KiB")) 1024 else if (eql(u8, unit, "MiB")) 1048576 else return error.InvalidUnit;
    return std.math.mul(u64, raw, factor);
}

fn parse(a: Allocator, bytes: []const u8, prior: []const Client) !?Client {
    var driver: ?[]const u8 = null;
    var pci: ?[]const u8 = null;
    var id: ?u64 = null;
    var lines = std.mem.tokenizeScalar(u8, bytes, '\n');
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const key = line[0..colon];
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (eql(u8, key, "drm-driver")) {
            if (driver != null or value.len == 0 or value.len > 64) return error.InvalidDriver;
            driver = value;
        } else if (eql(u8, key, "drm-pdev")) {
            if (pci != null or value.len == 0 or value.len > 32) return error.InvalidDevice;
            pci = value;
        } else if (eql(u8, key, "drm-client-id")) {
            if (id != null) return error.DuplicateClientId;
            id = try number(value);
        }
    }
    const name = driver orelse return null;
    const client = id orelse return error.MissingClientId;
    for (prior) |p| if (p.client_id == client and eql(u8, p.driver, name) and eql(u8, p.pci orelse "", pci orelse "")) return null;
    var result = Client{ .driver = try a.dupe(u8, name), .pci = if (pci) |bdf| try a.dupe(u8, bdf) else null, .client_id = client };
    lines = std.mem.tokenizeScalar(u8, bytes, '\n');
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const key = line[0..colon];
        const is_time = std.mem.startsWith(u8, key, "drm-engine-");
        if (std.mem.startsWith(u8, key, "drm-engine-capacity-")) continue;
        if (!is_time and !std.mem.startsWith(u8, key, "drm-resident-")) continue;
        const field = key[if (is_time) "drm-engine-".len else "drm-resident-".len..];
        const counters = if (is_time) &result.engines_ns.map else &result.resident_bytes.map;
        if (field.len == 0 or field.len > 64 or counters.count() >= 64 or counters.contains(field)) return error.InvalidField;
        try counters.put(a, try a.dupe(u8, field), try amount(line[colon + 1 ..], is_time));
    }
    return result;
}

/// Sample one already selected process. Check its start ticks before and after collection.
pub fn read(io: std.Io, a: Allocator, pid: i32, start_ticks: u64) !Snapshot {
    if (pid <= 0) return error.InvalidPid;
    if ((try proc.stat(io, pid)).start_ticks != start_ticks) return error.ProcessIdentityChanged;
    var result: Snapshot = .{};
    var clients: std.ArrayList(Client) = .empty;
    var path: [128]u8 = undefined;
    var dir = try std.Io.Dir.cwd().openDir(io, try std.fmt.bufPrint(&path, "/proc/{d}/fd", .{pid}), .{ .iterate = true });
    defer dir.close(io);
    var it = dir.iterate();
    var nvidia = false;
    var drm_seen = false;
    var descriptors: usize = 0;
    while (try it.next(io)) |entry| {
        if (descriptors == 4096 or clients.items.len == 64) {
            result.partial = true;
            break;
        }
        descriptors += 1;
        var link: [4096]u8 = undefined;
        const len = dir.readLink(io, entry.name, &link) catch {
            result.partial = true;
            continue;
        };
        const target = link[0..len];
        if (std.mem.startsWith(u8, target, "/dev/nvidia") and target.len > 11 and std.ascii.isDigit(target[11])) nvidia = true;
        if (!std.mem.startsWith(u8, target, "/dev/dri/")) continue;
        drm_seen = true;
        var bytes: [16384]u8 = undefined;
        const info = proc.readFileInto(io, pid, try std.fmt.bufPrint(&path, "fdinfo/{s}", .{entry.name}), &bytes) catch {
            result.partial = true;
            continue;
        };
        const client = parse(a, info, clients.items) catch |err| {
            if (err == error.OutOfMemory) return err;
            result.partial = true;
            continue;
        };
        if (client) |value| try clients.append(a, value);
    }
    result.drm = clients.items;
    if (drm_seen and clients.items.len == 0 and !nvidia) result.partial = true;
    if (nvidia) query(a, @intCast(pid), start_ticks, &result) catch |err| {
        if (err == error.OutOfMemory) return err;
        result.partial = true;
        result.nvml_error = @errorName(err);
    };
    if ((try proc.stat(io, pid)).start_ticks != start_ticks) return error.ProcessIdentityChanged;
    return result;
}

// NVML v3 process lists and timestamped utilization are separate driver interfaces.
const Process = extern struct { pid: u32, bytes: u64, gpu_instance: u32, compute_instance: u32 };
const Sample = extern struct { pid: u32, timestamp: u64, sm: u32, memory: u32, encoder: u32, decoder: u32 };
// zig-audit: acknowledge opaque_type
// reason: NVML defines an opaque device handle; no device memory is dereferenced.
const Device = *opaque {};
const nvml_not_found = 6;
const List = *const fn (Device, *u32, [*]Process) callconv(.c) c_int;

fn latest(samples: []const Sample, pid: u32, since: u64, now: u64) ?Utilization {
    var found: ?Utilization = null;
    for (samples) |s| {
        if (s.pid != pid or s.timestamp <= since or s.timestamp > now or s.sm > 100 or s.memory > 100) continue;
        if (found) |prior| if (prior.timestamp_us >= s.timestamp) continue;
        found = .{ .timestamp_us = s.timestamp, .sm_percent = s.sm, .memory_activity_percent = s.memory };
    }
    return found;
}

fn query(a: Allocator, pid: u32, start_ticks: u64, result: *Snapshot) !void {
    if (comptime !@import("builtin").link_libc or @import("builtin").link_mode == .static) return error.DynamicLoaderUnavailable;
    var lib = try std.DynLib.open("libnvidia-ml.so.1");
    defer lib.close();
    const init = lib.lookup(*const fn () callconv(.c) c_int, "nvmlInit_v2") orelse return error.MissingNvml;
    const shutdown = lib.lookup(*const fn () callconv(.c) c_int, "nvmlShutdown") orelse return error.MissingNvml;
    const count = lib.lookup(*const fn (*u32) callconv(.c) c_int, "nvmlDeviceGetCount_v2") orelse return error.MissingNvml;
    const handle = lib.lookup(*const fn (u32, *Device) callconv(.c) c_int, "nvmlDeviceGetHandleByIndex_v2") orelse return error.MissingNvml;
    const uuid = lib.lookup(*const fn (Device, [*]u8, u32) callconv(.c) c_int, "nvmlDeviceGetUUID") orelse return error.MissingNvml;
    const util = lib.lookup(*const fn (Device, [*]Sample, *u32, u64) callconv(.c) c_int, "nvmlDeviceGetProcessUtilization");
    if (init() != 0) return error.NvmlInit;
    defer if (shutdown() != 0) {
        result.partial = true;
    };
    var devices: u32 = 0;
    if (count(&devices) != 0 or devices > 64) return error.NvmlCount;
    const hz = std.c.getauxval(std.elf.AT.CLKTCK);
    if (hz == 0) return error.Clock;
    const boot_us = try clock.now(.BOOTTIME) / 1000;
    const wall_us = try clock.now(.REALTIME) / 1000;
    const age = boot_us -| try std.math.mul(u64, try std.math.add(u64, start_ticks, 1), 1000000) / hz;
    // Bound stale samples and exclude the process birth tick (PID reuse).
    const since = wall_us -| @min(age, 5_000_000);
    var rows: std.ArrayList(Nvidia) = .empty;
    for (0..devices) |i| {
        var dev: Device = undefined;
        if (handle(@intCast(i), &dev) != 0) {
            result.partial = true;
            continue;
        }
        var active = false;
        var memory: ?u64 = null;
        inline for (.{ "nvmlDeviceGetGraphicsRunningProcesses_v3", "nvmlDeviceGetComputeRunningProcesses_v3" }) |symbol| {
            if (lib.lookup(List, symbol)) |list| {
                var entries: [256]Process = undefined;
                var n: u32 = entries.len;
                if (list(dev, &n, &entries) == 0 and n <= entries.len) {
                    for (entries[0..n]) |p| if (p.pid == pid) {
                        active = true;
                        if (p.bytes != std.math.maxInt(u64)) memory = @max(memory orelse 0, p.bytes);
                    };
                } else result.partial = true;
            } else result.partial = true;
        }
        if (!active) continue;
        var id: [96]u8 = @splat(0);
        if (uuid(dev, &id, id.len) != 0) return error.NvmlUuid;
        var row = Nvidia{ .uuid = try a.dupe(u8, std.mem.sliceTo(&id, 0)), .framebuffer_bytes = memory, .utilization = null };
        if (util) |get| {
            var samples: [1024]Sample = undefined;
            var n: u32 = samples.len;
            const rc = get(dev, &samples, &n, since);
            if (rc == 0 and n <= samples.len) row.utilization = latest(samples[0..n], pid, since, try clock.now(.REALTIME) / 1000) else if (rc != nvml_not_found) result.partial = true;
        } else result.partial = true;
        try rows.append(a, row);
    }
    result.nvidia = rows.items;
    if (rows.items.len == 0) result.partial = true;
}

test "DRM client counters preserve zeros, units and device-scoped deduplication" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const fields = "drm-driver: i915\ndrm-client-id: 8\ndrm-engine-render: 0 ns\ndrm-resident-local: 2 MiB\n";
    const row = (try parse(a, fields, &.{})).?;
    try std.testing.expectEqual(0, row.engines_ns.map.get("render").?);
    try std.testing.expectEqual(2097152, row.resident_bytes.map.get("local").?);
    try std.testing.expect(try parse(a, fields, &.{row}) == null);
    try std.testing.expect(try parse(a, fields ++ "drm-pdev: 0000:01:00.0\n", &.{row}) != null);
    try std.testing.expectError(error.InvalidUnit, parse(a, fields ++ "drm-engine-copy: 7 ms\n", &.{}));
    try std.testing.expectError(error.InvalidField, parse(a, fields ++ "drm-engine-render: 0 ns\n", &.{}));
    try std.testing.expectError(error.Overflow, amount("18446744073709551615 MiB", false));
}
test "NVML samples must match PID, time window and bounds; zero is not missing" {
    var s = std.mem.zeroes(Sample);
    s.pid = 1;
    s.timestamp = 9;
    try std.testing.expect(latest(&.{s}, 1, 5, 10).?.sm_percent == 0);
    try std.testing.expect(latest(&.{s}, 2, 5, 10) == null);
    try std.testing.expect(latest(&.{s}, 1, 9, 10) == null);
    s.sm = 101;
    try std.testing.expect(latest(&.{s}, 1, 0, 10) == null);
}

test "GPU reader refuses stale process identity before discovery" {
    const pid = std.os.linux.getpid();
    try std.testing.expectError(error.ProcessIdentityChanged, read(std.testing.io, std.testing.allocator, pid, std.math.maxInt(u64)));
    try std.testing.expectError(error.InvalidPid, read(std.testing.io, std.testing.allocator, 0, 0));
}

test "newest in-window NVML sample wins regardless of order" {
    var old = std.mem.zeroes(Sample);
    old.pid = 12;
    old.timestamp = 10;
    var fresh = old;
    fresh.timestamp = 11;
    fresh.sm = 27;
    var future = old;
    future.timestamp = 14;
    try std.testing.expectEqual(27, latest(&.{ future, fresh, old }, 12, 8, 12).?.sm_percent);
}
