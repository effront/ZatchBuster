const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const exe = b.addExecutable(.{
        .name = "zb",
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    if (b.args) |args| {
        run_cmd.addArgs(args);
    }
    const run_step = b.step("run", "Run zb");
    run_step.dependOn(&run_cmd.step);

    const test_step = b.step("test", "Run all tests");

    const test_sources = [_][]const u8{
        "src/blackrock.zig",
        "src/wordlist.zig",
        "src/throttle.zig",
        "src/stats.zig",
        "src/filters/matcher.zig",
        "src/output.zig",
        "src/net/http_engine.zig",
        "src/net/pool.zig",
        "src/calibrator.zig",
        "src/recursion.zig",
        "src/checkpoint.zig",
        "src/vhost.zig",
        "src/modes/fuzz.zig",
        "src/net/tls.zig",
        "src/net/dns.zig",
    };

    for (test_sources) |src| {
        const t = b.addTest(.{
            .root_source_file = b.path(src),
            .target = target,
            .optimize = optimize,
        });
        const run_t = b.addRunArtifact(t);
        test_step.dependOn(&run_t.step);
    }
}
