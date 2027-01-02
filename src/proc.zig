//! Bounded Linux process observations.
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

/// Numeric kernel fields with explicit KiB suffixes.
pub const Counters = std.json.ArrayHashMap(u64);

/// Linux stat accounting counters.
pub const Stat = struct {
    start_ticks: u64,
    minor_faults: u64,
    major_faults: u64,
    user_ticks: u64,
    system_ticks: u64,
    threads: u64,
    vsize_bytes: u64,
    rss_pages: u64,
    cpu_ticks: u64,
};

/// Full process memory, CPU, descriptor and I/O observation.
pub const Sample = struct {
    minor_faults: u64,
    major_faults: u64,
    user_ticks: u64,
    system_ticks: u64,
    threads: u64,
    vsize_bytes: u64,
    rss_pages: u64,
    cpu_ticks: u64,
    main_task_runtime_ns: ?u64,
    status: Counters,
    smaps: Counters,
    statm_pages: [7]u64,
    fd_count: u32,
    io: Counters,
};

const default_read_limit = 128 * 1024;

fn read(io: Io, a: Allocator, pid: i32, name: []const u8) ![]u8 {
    return readFileAlloc(io, a, pid, name, default_read_limit);
}

/// Read a proc pseudo-file with a caller-selected byte limit.
pub fn readFileAlloc(io: Io, a: Allocator, pid: i32, name: []const u8, limit: usize) ![]u8 {
    var path: [128]u8 = undefined;
    return readPathAlloc(io, a, try std.fmt.bufPrint(&path, "/proc/{d}/{s}", .{ pid, name }), limit);
}

/// Read a bounded streaming pseudo-file into owned memory.
pub fn readPath(io: Io, a: Allocator, path: []const u8) ![]u8 {
    return readPathAlloc(io, a, path, default_read_limit);
}

fn readPathAlloc(io: Io, a: Allocator, path: []const u8, limit: usize) ![]u8 {
    const file = try Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);
    var buffer: [4096]u8 = undefined;
    var reader = file.readerStreaming(io, &buffer);
    return reader.interface.allocRemaining(a, .limited(limit));
}

/// Read a proc pseudo-file into caller storage, reserving one byte for the bound.
pub fn readFileInto(io: Io, pid: i32, name: []const u8, buffer: []u8) ![]const u8 {
    var path: [128]u8 = undefined;
    return readPathInto(io, try std.fmt.bufPrint(&path, "/proc/{d}/{s}", .{ pid, name }), buffer);
}

/// Read a pseudo-file through a bounded streaming buffer without allocating.
pub fn readPathInto(io: Io, path: []const u8, buffer: []u8) ![]const u8 {
    const file = try Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);
    var stream = file.readerStreaming(io, &.{});
    const count = try stream.interface.readSliceShort(buffer);
    if (count == buffer.len) return error.ProcReceiptTooLarge;
    return buffer[0..count];
}

/// Stat identity borrows the name from the input; counters are owned values.
pub const ParsedStat = struct { comm: []const u8, counts: Stat };

/// Decode Linux stat, including names containing closing parentheses.
pub fn parseStat(bytes: []const u8) !ParsedStat {
    const begin = std.mem.indexOfScalar(u8, bytes, '(') orelse return error.InvalidStat;
    const end = std.mem.lastIndexOfScalar(u8, bytes, ')') orelse return error.InvalidStat;
    if (begin >= end) return error.InvalidStat;
    var fields = std.mem.tokenizeAny(u8, bytes[end + 1 ..], " \n");
    var numbers: [22][]const u8 = undefined;
    for (&numbers) |*field| field.* = fields.next() orelse return error.InvalidStat;
    const user = try std.fmt.parseInt(u64, numbers[11], 10);
    const system = try std.fmt.parseInt(u64, numbers[12], 10);
    return .{ .comm = bytes[begin + 1 .. end], .counts = .{
        .start_ticks = try std.fmt.parseInt(u64, numbers[19], 10),
        .minor_faults = try std.fmt.parseInt(u64, numbers[7], 10),
        .major_faults = try std.fmt.parseInt(u64, numbers[9], 10),
        .user_ticks = user,
        .system_ticks = system,
        .threads = try std.fmt.parseInt(u64, numbers[17], 10),
        .vsize_bytes = try std.fmt.parseInt(u64, numbers[20], 10),
        .rss_pages = try std.fmt.parseInt(u64, numbers[21], 10),
        .cpu_ticks = try std.math.add(u64, user, system),
    } };
}

/// Sample direct child CPU and fault counters.
pub fn stat(io: Io, pid: i32) !Stat {
    var buffer: [4096]u8 = undefined;
    return (try parseStat(try readFileInto(io, pid, "stat", &buffer))).counts;
}

/// Process-wide stat counters are always included. Only pss walks memory maps.
pub const Selection = struct {
    scheduler: bool = false,
    storage: bool = false,
    memory: bool = false,
    pss: bool = false,
};

/// Linux schedstat describes the leader, not the sum of all threads.
pub const Scheduler = struct { runtime_ns: u64, wait_ns: u64, timeslices: u64 };

/// Kernel storage accounting, not bytes passed to read/write syscalls.
pub const Storage = struct { read_bytes: u64, write_bytes: u64 };

/// Bounded, non-atomic observation. Missing optional counters stay null.
pub const Observation = struct {
    pid: i32,
    counts: Stat,
    main_thread: ?Scheduler = null,
    storage: ?Storage = null,
    rss_kib: ?u64 = null,
    pss_kib: ?u64 = null,
};

fn scalar(bytes: []const u8, key: []const u8, kib: bool) ?u64 {
    var result: ?u64 = null;
    var lines = std.mem.tokenizeScalar(u8, bytes, '\n');
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, key) or line.len == key.len or line[key.len] != ':') continue;
        const field = counter(line) orelse return null;
        if (result != null or field.kib != kib) return null;
        result = std.fmt.parseInt(u64, field.value, 10) catch return null;
    }
    return result;
}

fn scheduler(bytes: []const u8) ?Scheduler {
    var fields = std.mem.tokenizeAny(u8, bytes, " \t\n");
    const result: Scheduler = .{
        .runtime_ns = std.fmt.parseInt(u64, fields.next() orelse return null, 10) catch return null,
        .wait_ns = std.fmt.parseInt(u64, fields.next() orelse return null, 10) catch return null,
        .timeslices = std.fmt.parseInt(u64, fields.next() orelse return null, 10) catch return null,
    };
    if (fields.next() != null) return null;
    return result;
}

fn storageCounters(bytes: []const u8) ?Storage {
    return .{
        .read_bytes = scalar(bytes, "read_bytes", false) orelse return null,
        .write_bytes = scalar(bytes, "write_bytes", false) orelse return null,
    };
}

/// Linux accepts a TID under /proc too. Never label one thread as a whole process.
pub fn observe(io: Io, pid: i32, selection: Selection) !Observation {
    if (pid <= 0) return error.InvalidPid;
    var result: Observation = .{ .pid = pid, .counts = try stat(io, pid) };
    var buf: [8192]u8 = undefined;
    const status = try readFileInto(io, pid, "status", &buf);
    const leader = scalar(status, "Tgid", false) orelse return error.InvalidStatus;
    if (leader != pid) return error.NotProcessLeader;
    if (selection.memory) result.rss_kib = scalar(status, "VmRSS", true);
    if (selection.scheduler) {
        if (readFileInto(io, pid, "schedstat", &buf) catch null) |bytes| result.main_thread = scheduler(bytes);
    }
    if (selection.storage) {
        if (readFileInto(io, pid, "io", &buf) catch null) |bytes| result.storage = storageCounters(bytes);
    }
    if (selection.pss) {
        if (readFileInto(io, pid, "smaps_rollup", &buf) catch null) |bytes| {
            result.pss_kib = scalar(bytes, "Pss", true);
            if (selection.memory) result.rss_kib = scalar(bytes, "Rss", true) orelse result.rss_kib;
        }
    }
    if ((try stat(io, pid)).start_ticks != result.counts.start_ticks) return error.ProcessIdentityChanged;
    return result;
}

/// Interval counters only. Memory and thread counts are gauges, not deltas.
pub const Delta = struct {
    user_ticks: u64,
    system_ticks: u64,
    cpu_ticks: u64,
    minor_faults: u64,
    major_faults: u64,
    main_thread: ?Scheduler,
    storage: ?Storage,
};

fn change(before: u64, after: u64) !u64 {
    return std.math.sub(u64, after, before) catch return error.CounterReset;
}

fn optionalDelta(comptime T: type, before: ?T, after: ?T) !?T {
    const first = before orelse return null;
    const last = after orelse return null;
    var result: T = undefined;
    inline for (@typeInfo(T).@"struct".field_names) |field| {
        @field(result, field) = try change(@field(first, field), @field(last, field));
    }
    return result;
}

/// Compare live boundaries from the same boot. Never subtract a reused PID.
pub fn delta(before: Observation, after: Observation) !Delta {
    const a = before.counts;
    const b = after.counts;
    if (before.pid != after.pid or a.start_ticks != b.start_ticks) return error.ProcessIdentityChanged;
    return .{
        .user_ticks = try change(a.user_ticks, b.user_ticks),
        .system_ticks = try change(a.system_ticks, b.system_ticks),
        .cpu_ticks = try change(a.cpu_ticks, b.cpu_ticks),
        .minor_faults = try change(a.minor_faults, b.minor_faults),
        .major_faults = try change(a.major_faults, b.major_faults),
        .main_thread = try optionalDelta(Scheduler, before.main_thread, after.main_thread),
        .storage = try optionalDelta(Storage, before.storage, after.storage),
    };
}

/// One proc counter value, borrowed from a line.
pub const Counter = struct { key: []const u8, value: []const u8, kib: bool };

/// Admit exactly one scalar with either no unit or a kernel kB unit.
pub fn counter(line: []const u8) ?Counter {
    const colon = std.mem.indexOfScalar(u8, line, ':') orelse return null;
    var values = std.mem.tokenizeAny(u8, line[colon + 1 ..], " \t");
    const value = values.next() orelse return null;
    const unit = values.next();
    if (unit) |word| {
        if (!std.mem.eql(u8, word, "kB") or values.next() != null) return null;
    }
    return .{ .key = line[0..colon], .value = value, .kib = unit != null };
}

/// Cheap RSS and thread observation from status alone, in KiB.
pub const MemoryStatus = struct {
    rss_kib: usize,
    rss_hwm_kib: usize,
    rss_anon_kib: usize,
    rss_file_kib: usize,
    threads: usize,
};

/// Decode all five required status counters, rejecting missing or duplicate values.
pub fn parseMemoryStatus(bytes: []const u8) !MemoryStatus {
    var result: MemoryStatus = undefined;
    var seen: u8 = 0;
    var lines = std.mem.tokenizeScalar(u8, bytes, '\n');
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        inline for (.{
            .{ "VmRSS", "rss_kib", true },
            .{ "VmHWM", "rss_hwm_kib", true },
            .{ "RssAnon", "rss_anon_kib", true },
            .{ "RssFile", "rss_file_kib", true },
            .{ "Threads", "threads", false },
        }, 0..) |entry, index| {
            if (std.mem.eql(u8, line[0..colon], entry[0])) {
                const field = counter(line) orelse return error.InvalidMemoryStatus;
                const bit: u8 = 1 << index;
                if (seen & bit != 0 or field.kib != entry[2]) return error.InvalidMemoryStatus;
                @field(result, entry[1]) = try std.fmt.parseInt(usize, field.value, 10);
                seen |= bit;
            }
        }
    }
    if (seen != 0b11111) return error.IncompleteMemoryStatus;
    if (result.threads == 0) return error.InvalidMemoryStatus;
    return result;
}

/// Sample status alone, without allocating or reading expensive memory maps.
pub fn memoryStatus(io: Io, pid: i32) !MemoryStatus {
    var buffer: [8192]u8 = undefined;
    return parseMemoryStatus(try readFileInto(io, pid, "status", &buffer));
}

test "selective status requires distinct numeric fields and exact units" {
    const memory = "VmRSS: 30 kB\nVmHWM: 48 kB\nRssAnon: 12 kB\nRssFile: 18 kB\n";
    const bytes = memory ++ "Threads: 2\n";
    const expected: MemoryStatus = .{ .rss_kib = 30, .rss_hwm_kib = 48, .rss_anon_kib = 12, .rss_file_kib = 18, .threads = 2 };
    try std.testing.expectEqual(expected, try parseMemoryStatus(bytes));
    try std.testing.expectError(error.IncompleteMemoryStatus, parseMemoryStatus(memory));
    try std.testing.expectError(error.InvalidMemoryStatus, parseMemoryStatus(bytes ++ "VmRSS: 30 kB\n"));
    try std.testing.expectError(error.InvalidMemoryStatus, parseMemoryStatus("VmRSS: 30\n" ++ bytes));
}

fn numeric(a: Allocator, bytes: []const u8) !Counters {
    var result: Counters = .{};
    var lines = std.mem.tokenizeScalar(u8, bytes, '\n');
    while (lines.next()) |line| {
        const field = counter(line) orelse continue;
        const number = std.fmt.parseInt(u64, field.value, 10) catch continue;
        const key = if (field.kib) try std.fmt.allocPrint(a, "{s}_kib", .{field.key}) else try a.dupe(u8, field.key);
        try result.map.put(a, key, number);
    }
    return result;
}

fn counters(io: Io, a: Allocator, pid: i32, name: []const u8) !Counters {
    const bytes = try read(io, a, pid, name);
    defer a.free(bytes);
    return numeric(a, bytes);
}

/// Capture process accounting at one boundary; counters use the caller's arena.
pub fn sample(io: Io, a: Allocator, pid: i32) !Sample {
    const counts = try stat(io, pid);
    const sched = read(io, a, pid, "schedstat") catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    defer if (sched) |bytes| a.free(bytes);
    const runtime = if (sched) |bytes| blk: {
        var fields = std.mem.tokenizeScalar(u8, bytes, ' ');
        break :blk try std.fmt.parseInt(u64, fields.next() orelse return error.InvalidSchedstat, 10);
    } else null;
    const statm = try read(io, a, pid, "statm");
    defer a.free(statm);
    var pages: [7]u64 = undefined;
    var fields = std.mem.tokenizeAny(u8, statm, " \n");
    for (&pages) |*page| page.* = try std.fmt.parseInt(u64, fields.next() orelse return error.InvalidStatm, 10);
    const result: Sample = .{
        .minor_faults = counts.minor_faults,
        .major_faults = counts.major_faults,
        .user_ticks = counts.user_ticks,
        .system_ticks = counts.system_ticks,
        .threads = counts.threads,
        .vsize_bytes = counts.vsize_bytes,
        .rss_pages = counts.rss_pages,
        .cpu_ticks = counts.cpu_ticks,
        .main_task_runtime_ns = runtime,
        .status = try counters(io, a, pid, "status"),
        .smaps = try counters(io, a, pid, "smaps_rollup"),
        .statm_pages = pages,
        .fd_count = try fdCount(io, pid),
        .io = try counters(io, a, pid, "io"),
    };
    if ((try stat(io, pid)).start_ticks != counts.start_ticks) return error.ProcessIdentityChanged;
    return result;
}

/// Count open descriptor entries for the selected process.
pub fn fdCount(io: Io, pid: i32) !u32 {
    var path: [128]u8 = undefined;
    var dir = try Io.Dir.cwd().openDir(io, try std.fmt.bufPrint(&path, "/proc/{d}/fd", .{pid}), .{ .iterate = true });
    defer dir.close(io);
    var iterator = dir.iterate();
    var fd_count: u32 = 0;
    while (try iterator.next(io) != null) fd_count += 1;
    return fd_count;
}

/// Require the named numeric kernel counter.
pub fn get(values: Counters, key: []const u8) !u64 {
    return values.map.get(key) orelse error.MissingCounter;
}

test "stat names may contain closing parentheses" {
    const counts = (try parseStat("123 (name ) weird) S 1 1 1 0 0 0 7 0 9 0 11 12 0 0 0 0 17 0 0 20 21")).counts;
    try std.testing.expectEqual(@as(u64, 23), counts.cpu_ticks);
    try std.testing.expectEqual(@as(u64, 21), counts.rss_pages);
}

/// Exact descriptor-number to kernel target mapping for a live direct child.
pub const Descriptors = std.json.ArrayHashMap([]const u8);

/// Snapshot borrowed kernel descriptor links into the caller's evidence arena.
pub fn descriptorLinks(io: Io, a: Allocator, pid: i32) !Descriptors {
    var path: [96]u8 = undefined;
    var directory = try Io.Dir.cwd().openDir(io, try std.fmt.bufPrint(&path, "/proc/{d}/fd", .{pid}), .{ .iterate = true });
    defer directory.close(io);
    var iterator = directory.iterate();
    var result: Descriptors = .{};
    while (try iterator.next(io)) |entry| {
        if (result.map.count() >= 4096) return error.DescriptorLimit;
        var target: [4096]u8 = undefined;
        const len = try directory.readLink(io, entry.name, &target);
        if (len == target.len) return error.DescriptorTargetLimit;
        try result.map.put(a, try a.dupe(u8, entry.name), try a.dupe(u8, target[0..len]));
    }
    return result;
}

/// Check a complete descriptor census for equality, independent of directory order.
pub fn sameDescriptors(first: Descriptors, second: Descriptors) bool {
    if (first.map.count() != second.map.count()) return false;
    for (first.map.keys(), first.map.values()) |key, value| {
        if (!std.mem.eql(u8, value, second.map.get(key) orelse return false)) return false;
    }
    return true;
}

/// Bounded census of visible executable basenames. Never choose from a truncated list.
pub const Matches = struct {
    pids: [16]i32 = @splat(0),
    count: usize = 0,
    partial: bool = false,

    fn add(self: *Matches, pid: i32) void {
        if (self.count == self.pids.len) {
            self.partial = true;
            return;
        }
        self.pids[self.count] = pid;
        self.count += 1;
    }

    /// Return an unambiguous PID or let the caller report the candidate list.
    pub fn unique(self: *const Matches) !i32 {
        if (self.partial) return error.AppSearchIncomplete;
        return switch (self.count) {
            0 => error.AppNotFound,
            1 => self.pids[0],
            else => error.AmbiguousApp,
        };
    }
};

fn matchesApp(io: Io, pid: i32, name: []const u8) !bool {
    var path: [32]u8 = undefined;
    var target: [4096]u8 = undefined;
    const link = try std.fmt.bufPrint(&path, "/proc/{d}/exe", .{pid});
    const len = try Io.Dir.cwd().readLink(io, link, &target);
    if (len == target.len) return error.DescriptorTargetLimit;
    return std.mem.eql(u8, std.fs.path.basename(target[0..len]), name);
}

/// Resolve once outside the sampling loop. Ignore invisible or exited processes.
/// Executable names come from /proc/PID/exe, not the truncated comm or argv.
pub fn findApp(io: Io, name: []const u8) !Matches {
    if (name.len == 0 or name.len > 255 or std.mem.indexOfAny(u8, name, "/\x00") != null) return error.InvalidApp;
    var directory = try Io.Dir.cwd().openDir(io, "/proc", .{ .iterate = true });
    defer directory.close(io);
    var entries = directory.iterate();
    var result: Matches = .{};
    var visited: usize = 0;
    while (try entries.next(io)) |entry| {
        if (visited == 8192) {
            result.partial = true;
            break;
        }
        visited += 1;
        if (!std.ascii.isDigit(entry.name[0])) continue;
        const pid = std.fmt.parseInt(i32, entry.name, 10) catch continue;
        const matches = matchesApp(io, pid, name) catch |err| switch (err) {
            error.AccessDenied, error.FileNotFound => continue,
            else => return err,
        };
        if (matches) result.add(pid);
        if (result.partial) break;
    }
    std.mem.sort(i32, result.pids[0..result.count], {}, std.sort.asc(i32));
    return result;
}

/// Guard the interval boundary against a replaced PID or a different executable.
pub fn verifyApp(io: Io, pid: i32, start_ticks: u64, name: []const u8) !void {
    if (!try matchesApp(io, pid, name)) return error.ProcessIdentityChanged;
    if ((try stat(io, pid)).start_ticks != start_ticks) return error.ProcessIdentityChanged;
}

test "executable lookup is exact and rejects ambiguous or incomplete results" {
    var matches: Matches = .{};
    try std.testing.expectError(error.AppNotFound, matches.unique());
    matches.add(1);
    try std.testing.expectEqual(1, try matches.unique());
    for (2..17) |pid| matches.add(@intCast(pid));
    try std.testing.expectError(error.AmbiguousApp, matches.unique());
    matches.add(17);
    try std.testing.expectError(error.AppSearchIncomplete, matches.unique());

    const io = std.testing.io;
    try std.testing.expectError(error.InvalidApp, findApp(io, "bin/test"));
    try std.testing.expectError(error.InvalidApp, findApp(io, ""));
    try std.testing.expectError(error.InvalidApp, findApp(io, &@as([256]u8, @splat(120))));
    const pid = std.os.linux.getpid();
    var buffer: [4096]u8 = undefined;
    const len = try Io.Dir.cwd().readLink(io, "/proc/self/exe", &buffer);
    const name = std.fs.path.basename(buffer[0..len]);
    const live = try findApp(io, name);
    if (!live.partial) try std.testing.expect(std.mem.indexOfScalar(i32, live.pids[0..live.count], pid) != null);
    const ticks = (try stat(io, pid)).start_ticks;
    try verifyApp(io, pid, ticks, name);
    try std.testing.expectError(error.ProcessIdentityChanged, verifyApp(io, pid, ticks, name[1..]));
}

test "unavailable optional counters differ from zero and reject malformed fields" {
    try std.testing.expectEqual(Scheduler{ .runtime_ns = 31, .wait_ns = 0, .timeslices = 5 }, scheduler("31 0 5\n").?);
    try std.testing.expect(scheduler("31 5") == null);
    try std.testing.expect(scheduler("31 5 0 2") == null);
    const storage = "read_bytes: 0\nwrite_bytes: 30\ncancelled_write_bytes: 7\n";
    try std.testing.expectEqual(Storage{ .read_bytes = 0, .write_bytes = 30 }, storageCounters(storage).?);
    try std.testing.expect(storageCounters(storage ++ "read_bytes: 12\n") == null);
    try std.testing.expect(storageCounters("read_bytes: 7 kB\nwrite_bytes: 42") == null);
    try std.testing.expectEqual(@as(?u64, 28), scalar("Pss_Anon: 19 kB\nPss: 28 kB", "Pss", true));
}

test "process interval rejects PID reuse and counter resets" {
    const io = std.testing.io;
    const pid = std.os.linux.getpid();
    try std.testing.expectError(error.InvalidPid, observe(io, 0, .{}));
    const cheap = try observe(io, pid, .{});
    try std.testing.expect(cheap.main_thread == null and cheap.storage == null and cheap.rss_kib == null and cheap.pss_kib == null);
    const full = try observe(io, pid, .{ .scheduler = true, .storage = true, .memory = true, .pss = true });
    try std.testing.expect(full.rss_kib.? > 0 and full.pss_kib.? > 0);
    try std.testing.expect((try delta(cheap, full)).storage == null);
    var a = cheap;
    a.main_thread = .{ .runtime_ns = 23, .wait_ns = 34, .timeslices = 7 };
    a.storage = .{ .read_bytes = 160, .write_bytes = 256 };
    var b = a;
    b.main_thread.?.wait_ns += 10;
    b.storage.?.read_bytes += 20;
    const diff = try delta(a, b);
    try std.testing.expectEqual(10, diff.main_thread.?.wait_ns);
    try std.testing.expectEqual(20, diff.storage.?.read_bytes);
    try std.testing.expectError(error.CounterReset, delta(b, a));
    b.counts.cpu_ticks += 1;
    try std.testing.expectError(error.CounterReset, delta(b, a));
    b.counts.start_ticks += 1;
    try std.testing.expectError(error.ProcessIdentityChanged, delta(a, b));
    b = a;
    b.pid += 1;
    try std.testing.expectError(error.ProcessIdentityChanged, delta(a, b));
}
