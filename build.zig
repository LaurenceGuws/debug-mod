//! Export diagnostic observations and their independent proofs.
const std = @import("std");

/// Build the dependency-free diagnostic module.
pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const module = b.addModule("debug", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const tests = b.addTest(.{ .root_module = module, .use_llvm = false, .use_lld = false });
    const test_step = b.step("test", "Run diagnostic proofs");
    test_step.dependOn(&b.addRunArtifact(tests).step);
    const audit = b.addSystemCommand(&.{ "zig-audit", "check" });
    audit.setCwd(b.path("."));
    const audit_step = b.step("audit", "Audit owned Zig source");
    audit_step.dependOn(&audit.step);
    const format = b.addFmt(.{ .paths = &.{ b.path("src"), b.path("build.zig"), b.path("build.zig.zon") }, .check = true });
    const check = b.step("check", "Run diagnostic proofs and audit");
    check.dependOn(test_step);
    check.dependOn(audit_step);
    check.dependOn(&format.step);
    b.default_step = check;
}
