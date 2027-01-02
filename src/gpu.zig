//! Linux process and NVIDIA board GPU counters. No process discovery, waiting or rate policy.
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
    encoder_percent: ?u32 = null,
    decoder_percent: ?u32 = null,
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
    var session: Session = .{};
    errdefer session.deinit();
    var snapshot = try session.readProcess(io, a, pid, start_ticks);
    if (!session.close()) snapshot.partial = true;
    return snapshot;
}

fn scan(session: *Session, io: std.Io, a: Allocator, pid: i32, start_ticks: u64) !Snapshot {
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
    var invalid_clients: usize = 0;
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
            // Failed parses may have retained a partial row in the sample arena.
            invalid_clients += 1;
            if (invalid_clients >= 64) break;
            continue;
        };
        if (client) |value| try clients.append(a, value);
    }
    result.drm = clients.items;
    if (drm_seen and clients.items.len == 0 and !nvidia) result.partial = true;
    if (nvidia) try addNvidia(session, a, @intCast(pid), start_ticks, .boundary, &result);
    if ((try proc.stat(io, pid)).start_ticks != start_ticks) return error.ProcessIdentityChanged;
    return result;
}

const Phase = enum { boundary, activity };

fn addNvidia(session: *Session, a: Allocator, pid: u32, start_ticks: u64, phase: Phase, result: *Snapshot) !void {
    query(session, a, pid, start_ticks, phase, result) catch |err| {
        if (err == error.OutOfMemory) return err;
        result.partial = true;
        result.nvml_error = @errorName(err);
    };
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
        found = .{
            .timestamp_us = s.timestamp,
            .sm_percent = s.sm,
            .memory_activity_percent = s.memory,
            .encoder_percent = if (s.encoder <= 100) s.encoder else null,
            .decoder_percent = if (s.decoder <= 100) s.decoder else null,
        };
    }
    return found;
}

/// Independent device groups. Defaults discover identity only.
pub const Selection = struct {
    energy: bool = false,
    power: bool = false,
    clocks: bool = false,
    temperature: bool = false,
    pcie: bool = false,
    pstate: bool = false,
    memory: bool = false,
    activity: bool = false,
    video: bool = false,
};

/// Each video engine has its own driver sampling period, not the caller's interval.
pub const Video = struct { percent: u32, period_us: u32 };

/// Board values never belong to a process. PCIe direction is GPU-centric;
/// NVML reports KB/s sampled over a short window, not cumulative bytes.
pub const Board = struct {
    uuid: []const u8,
    pci_bdf: []const u8,
    encoder: ?Video = null,
    decoder: ?Video = null,
    energy_mj: ?u64 = null,
    power_mw: ?u32 = null,
    graphics_mhz: ?u32 = null,
    memory_mhz: ?u32 = null,
    temperature_c: ?u32 = null,
    rx_kb_s: ?u32 = null,
    tx_kb_s: ?u32 = null,
    pstate: ?u32 = null,
    memory_total_bytes: ?u64 = null,
    memory_used_bytes: ?u64 = null,
    busy_percent: ?u32 = null,
    memory_activity_percent: ?u32 = null,
    partial: bool = false,
};

/// NVIDIA device observations; partial includes failed device discovery.
pub const Boards = struct {
    devices: []const Board = &.{},
    partial: bool = false,
};

const Pci = extern struct {
    legacy: [16]u8,
    domain: u32,
    bus: u32,
    device: u32,
    device_id: u32,
    subsystem_id: u32,
    bdf: [32]u8,
};
const Memory = extern struct { total: u64, free: u64, used: u64 };
const Activity = extern struct { gpu: u32, memory: u32 };
const Status = *const fn () callconv(.c) c_int;
const Count = *const fn (*u32) callconv(.c) c_int;
const Handle = *const fn (u32, *Device) callconv(.c) c_int;
const Uuid = *const fn (Device, [*]u8, u32) callconv(.c) c_int;
const Metric = *const fn (Device, *u32) callconv(.c) c_int;
const Indexed = *const fn (Device, u32, *u32) callconv(.c) c_int;
const VideoUtil = *const fn (Device, *u32, *u32) callconv(.c) c_int;
const ProcessUtil = *const fn (Device, [*]Sample, *u32, u64) callconv(.c) c_int;
const max_devices = 64;

// One loader and symbol table per invocation. Never cache by enumeration index.
const Nvml = struct {
    lib: std.DynLib,
    shutdown: Status,
    count: Count,
    handle: Handle,
    uuid: Uuid,
    pci: ?*const fn (Device, *Pci) callconv(.c) c_int,
    energy: ?*const fn (Device, *u64) callconv(.c) c_int,
    memory: ?*const fn (Device, *Memory) callconv(.c) c_int,
    activity: ?*const fn (Device, *Activity) callconv(.c) c_int,
    power: ?Metric,
    pstate: ?Metric,
    clocks: ?Indexed,
    temperature: ?Indexed,
    pcie: ?Indexed,
    encoder: ?VideoUtil,
    decoder: ?VideoUtil,
    processes: [2]?List,
    utilization: ?ProcessUtil,

    fn open() !Nvml {
        if (comptime !@import("builtin").link_libc or @import("builtin").link_mode == .static) return error.DynamicLoaderUnavailable;
        var lib = try std.DynLib.open("libnvidia-ml.so.1");
        errdefer lib.close();
        const init = lib.lookup(Status, "nvmlInit_v2") orelse return error.MissingNvml;
        const api = Nvml{
            .lib = lib,
            .shutdown = lib.lookup(Status, "nvmlShutdown") orelse return error.MissingNvml,
            .count = lib.lookup(Count, "nvmlDeviceGetCount_v2") orelse return error.MissingNvml,
            .handle = lib.lookup(Handle, "nvmlDeviceGetHandleByIndex_v2") orelse return error.MissingNvml,
            .uuid = lib.lookup(Uuid, "nvmlDeviceGetUUID") orelse return error.MissingNvml,
            .pci = lib.lookup(*const fn (Device, *Pci) callconv(.c) c_int, "nvmlDeviceGetPciInfo_v3"),
            .energy = lib.lookup(*const fn (Device, *u64) callconv(.c) c_int, "nvmlDeviceGetTotalEnergyConsumption"),
            .memory = lib.lookup(*const fn (Device, *Memory) callconv(.c) c_int, "nvmlDeviceGetMemoryInfo"),
            .activity = lib.lookup(*const fn (Device, *Activity) callconv(.c) c_int, "nvmlDeviceGetUtilizationRates"),
            .power = lib.lookup(Metric, "nvmlDeviceGetPowerUsage"),
            .pstate = lib.lookup(Metric, "nvmlDeviceGetPerformanceState"),
            .clocks = lib.lookup(Indexed, "nvmlDeviceGetClockInfo"),
            .temperature = lib.lookup(Indexed, "nvmlDeviceGetTemperature"),
            .encoder = lib.lookup(VideoUtil, "nvmlDeviceGetEncoderUtilization"),
            .decoder = lib.lookup(VideoUtil, "nvmlDeviceGetDecoderUtilization"),
            .pcie = lib.lookup(Indexed, "nvmlDeviceGetPcieThroughput"),
            .processes = .{ lib.lookup(List, "nvmlDeviceGetGraphicsRunningProcesses_v3"), lib.lookup(List, "nvmlDeviceGetComputeRunningProcesses_v3") },
            .utilization = lib.lookup(ProcessUtil, "nvmlDeviceGetProcessUtilization"),
        };
        if (init() != 0) return error.NvmlInit;
        return api;
    }

    fn deviceCount(self: *const Nvml) !u32 {
        var n: u32 = 0;
        if (self.count(&n) != 0 or n > max_devices) return error.NvmlCount;
        return n;
    }

    fn readUuid(self: *const Nvml, a: Allocator, dev: Device) ![]const u8 {
        var id: [96]u8 = @splat(0);
        if (self.uuid(dev, &id, id.len) != 0) return error.NvmlUuid;
        const bytes = std.mem.sliceTo(&id, 0);
        if (bytes.len == 0 or bytes.len == id.len) return error.NvmlUuid;
        return a.dupe(u8, bytes);
    }
};

fn normalizeBdf(raw: []const u8) ![12]u8 {
    const bdf = if (raw.len == 16 and std.mem.startsWith(u8, raw, "0000")) raw[4..] else raw;
    if (bdf.len != 12 or bdf[4] != ':' or bdf[7] != ':' or bdf[10] != '.') return error.InvalidDevice;
    var out: [12]u8 = undefined;
    for (bdf, 0..) |ch, i| {
        if (i != 4 and i != 7 and i != 10 and !std.ascii.isHex(ch)) return error.InvalidDevice;
        out[i] = std.ascii.toLower(ch);
    }
    if (out[8] > '1' or out[11] > '7') return error.InvalidDevice;
    return out;
}

fn scalar(dev: Device, get: ?Metric) ?u32 {
    var value: u32 = 0;
    if ((get orelse return null)(dev, &value) != 0) return null;
    return value;
}

fn indexed(dev: Device, get: ?Indexed, index: u32) ?u32 {
    var value: u32 = 0;
    if ((get orelse return null)(dev, index, &value) != 0) return null;
    return value;
}

fn videoRate(dev: Device, read_rate: ?VideoUtil) ?Video {
    const get = read_rate orelse return null;
    var percent: u32 = 0;
    var period: u32 = 0;
    if (get(dev, &percent, &period) != 0 or percent > 100 or period == 0) return null;
    return .{ .percent = percent, .period_us = period };
}

fn readCounters(api: *const Nvml, dev: Device, select: Selection, row: *Board) void {
    if (select.video) {
        row.encoder = videoRate(dev, api.encoder);
        row.decoder = videoRate(dev, api.decoder);
        if (row.encoder == null or row.decoder == null) row.partial = true;
    }
    if (select.energy) {
        var mj: u64 = 0;
        if (api.energy) |get| {
            if (get(dev, &mj) == 0) row.energy_mj = mj;
        }
        if (row.energy_mj == null) row.partial = true;
    }
    if (select.power) {
        row.power_mw = scalar(dev, api.power);
        if (row.power_mw == null) row.partial = true;
    }
    if (select.pstate) {
        if (scalar(dev, api.pstate)) |state| {
            if (state <= 15) row.pstate = state;
        }
        if (row.pstate == null) row.partial = true;
    }
    if (select.temperature) {
        row.temperature_c = indexed(dev, api.temperature, 0);
        if (row.temperature_c == null) row.partial = true;
    }
    if (select.clocks) {
        row.graphics_mhz = indexed(dev, api.clocks, 0);
        row.memory_mhz = indexed(dev, api.clocks, 2);
        if (row.graphics_mhz == null or row.memory_mhz == null) row.partial = true;
    }
    if (select.pcie) {
        row.tx_kb_s = indexed(dev, api.pcie, 0);
        row.rx_kb_s = indexed(dev, api.pcie, 1);
        if (row.tx_kb_s == null or row.rx_kb_s == null) row.partial = true;
    }
    if (select.memory) {
        var memory: Memory = undefined;
        if (api.memory) |get| {
            if (get(dev, &memory) == 0 and memory.used <= memory.total) {
                row.memory_total_bytes = memory.total;
                row.memory_used_bytes = memory.used;
            }
        }
        if (row.memory_total_bytes == null) row.partial = true;
    }
    if (select.activity) {
        var rates: Activity = undefined;
        if (api.activity) |get| {
            if (get(dev, &rates) == 0 and rates.gpu <= 100 and rates.memory <= 100) {
                row.busy_percent = rates.gpu;
                row.memory_activity_percent = rates.memory;
            }
        }
        if (row.busy_percent == null) row.partial = true;
    }
}

/// One caller-owned sampling window. A missing loader is remembered only for
/// this window. Per-sample arenas may be reset without affecting the session.
pub const Session = struct {
    driver: ?Nvml = null,
    failure: ?(std.DynLib.Error || error{ DynamicLoaderUnavailable, MissingNvml, NvmlInit }) = null,

    fn getDriver(self: *Session) !*const Nvml {
        if (self.failure) |err| return err;
        if (self.driver == null) self.driver = Nvml.open() catch |err| {
            self.failure = err;
            return err;
        };
        return &self.driver.?;
    }

    fn close(self: *Session) bool {
        defer self.* = .{};
        if (self.driver) |*api| {
            defer api.lib.close();
            return api.shutdown() == 0;
        }
        return true;
    }

    /// Release the optional driver; safe even when no NVIDIA reader ran.
    pub fn deinit(self: *Session) void {
        if (!self.close()) std.log.warn("NVML shutdown failed", .{});
    }

    /// Collect only requested NVIDIA board counters, not per-process telemetry.
    pub fn boards(self: *Session, a: Allocator, select: Selection) !Boards {
        const api = try self.getDriver();
        const pci = api.pci orelse return error.MissingNvml;
        const n = try api.deviceCount();
        const rows = try a.alloc(Board, n);
        var length: usize = 0;
        var partial = false;
        for (0..n) |i| {
            var dev: Device = undefined;
            var info: Pci = undefined;
            if (api.handle(@intCast(i), &dev) != 0 or pci(dev, &info) != 0) {
                partial = true;
                continue;
            }
            const bdf = normalizeBdf(std.mem.sliceTo(&info.bdf, 0)) catch {
                partial = true;
                continue;
            };
            const id = api.readUuid(a, dev) catch |err| {
                if (err == error.OutOfMemory) return err;
                partial = true;
                continue;
            };
            var row = Board{ .uuid = id, .pci_bdf = try a.dupe(u8, &bdf) };
            readCounters(api, dev, select, &row);
            if (row.partial) partial = true;
            rows[length] = row;
            length += 1;
        }
        return .{ .devices = rows[0..length], .partial = partial };
    }

    /// Activity-only tick: check PID and driver timestamps without listing
    /// every graphics and compute process for unused framebuffer sizes.
    pub fn readNvidia(self: *Session, io: std.Io, a: Allocator, pid: i32, start_ticks: u64) !Snapshot {
        if (pid <= 0) return error.InvalidPid;
        if ((try proc.stat(io, pid)).start_ticks != start_ticks) return error.ProcessIdentityChanged;
        var result: Snapshot = .{};
        try addNvidia(self, a, @intCast(pid), start_ticks, .activity, &result);
        if ((try proc.stat(io, pid)).start_ticks != start_ticks) return error.ProcessIdentityChanged;
        return result;
    }

    /// Collect process counters with identity checks around the entire scan.
    pub fn readProcess(self: *Session, io: std.Io, a: Allocator, pid: i32, start_ticks: u64) !Snapshot {
        return scan(self, io, a, pid, start_ticks);
    }
};

fn query(session: *Session, a: Allocator, pid: u32, start_ticks: u64, phase: Phase, result: *Snapshot) !void {
    if (comptime !@import("builtin").link_libc or @import("builtin").link_mode == .static) return error.DynamicLoaderUnavailable;
    const api = try session.getDriver();
    const devices = try api.deviceCount();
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
        if (api.handle(@intCast(i), &dev) != 0) {
            result.partial = true;
            continue;
        }
        var active = false;
        var memory: ?u64 = null;
        if (phase == .boundary) for (api.processes) |maybe_list| {
            if (maybe_list) |list| {
                var entries: [256]Process = undefined;
                var n: u32 = entries.len;
                if (list(dev, &n, &entries) == 0 and n <= entries.len) {
                    for (entries[0..n]) |p| if (p.pid == pid) {
                        active = true;
                        if (p.bytes != std.math.maxInt(u64)) memory = @max(memory orelse 0, p.bytes);
                    };
                } else result.partial = true;
            } else result.partial = true;
        };
        if (phase == .boundary and !active) continue;
        var row = Nvidia{ .uuid = try api.readUuid(a, dev), .framebuffer_bytes = memory, .utilization = null };
        if (api.utilization) |get| {
            var samples: [1024]Sample = undefined;
            var n: u32 = samples.len;
            const rc = get(dev, &samples, &n, since);
            if (rc == 0 and n <= samples.len) row.utilization = latest(samples[0..n], pid, since, try clock.now(.REALTIME) / 1000) else if (rc != nvml_not_found) result.partial = true;
        } else result.partial = true;
        if (phase == .activity and row.utilization == null) continue;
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
    s.encoder = std.math.maxInt(u32);
    s.decoder = 0;
    const v = latest(&.{s}, 1, 0, 10).?;
    try std.testing.expect(v.encoder_percent == null and v.decoder_percent.? == 0);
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

test "PCI identity preserves function, rejects truncated domains and non-device fields" {
    try std.testing.expectEqualStrings("0000:ab:1f.7", &(try normalizeBdf("00000000:AB:1F.7")));
    try std.testing.expectEqualStrings("1234:01:00.0", &(try normalizeBdf("1234:01:00.0")));
    for ([_][]const u8{ "FFFF0000:AB:00.0", "0000:ab:20.0", "0000:01:00.8", "0000:0g:00.0", "" }) |bad| {
        try std.testing.expectError(error.InvalidDevice, normalizeBdf(bad));
    }
}

test "NVIDIA failure remains cached until window ends; PID checks precede driver work" {
    var session = Session{ .failure = error.NvmlInit };
    try std.testing.expectError(error.NvmlInit, session.boards(std.testing.allocator, .{}));
    try std.testing.expectError(error.ProcessIdentityChanged, session.readNvidia(std.testing.io, std.testing.allocator, std.os.linux.getpid(), std.math.maxInt(u64)));
    session.deinit();
    try std.testing.expect(session.failure == null and session.driver == null);
}

test "optional dynamic NVML session reads selected groups twice without retaining arenas" {
    if (comptime !@import("builtin").link_libc or @import("builtin").link_mode == .static) return error.SkipZigTest;
    var session: Session = .{};
    defer session.deinit();
    for (0..2) |i| {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        const all = i == 1;
        const result = session.boards(arena.allocator(), .{ .power = true, .video = all, .energy = all, .activity = all, .pcie = all, .clocks = all, .memory = all, .temperature = all, .pstate = all }) catch |err| {
            if (session.failure != null) return error.SkipZigTest;
            return err;
        };
        try std.testing.expect(result.devices.len <= max_devices);
        for (result.devices) |row| {
            try std.testing.expect(row.uuid.len != 0 and row.pci_bdf.len == 12);
            if (!all) try std.testing.expect(row.encoder == null and row.decoder == null and row.energy_mj == null and row.graphics_mhz == null and row.memory_total_bytes == null);
            if (!row.partial) try std.testing.expect(row.power_mw != null);
        }
    }
}
