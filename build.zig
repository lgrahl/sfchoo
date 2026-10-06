const std = @import("std");

pub fn build(build_: *std.Build) void {
    const target = build_.standardTargetOptions(.{});
    const optimize = build_.standardOptimizeOption(.{});

    const module = build_.addModule("sfchoo", .{
        .root_source_file = build_.path("src/root.zig"),
        .target = target,
    });

    const executable = build_.addExecutable(.{
        .name = "sfchoo",
        .root_module = build_.createModule(.{
            .root_source_file = build_.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "sfchoo", .module = module },
            },
        }),
    });
    build_.installArtifact(executable);

    {
        const check_executable = build_.step("check", "Check if it compiles");
        check_executable.dependOn(&executable.step);
    }

    {
        const run_executable = build_.addRunArtifact(executable);
        const run_step = build_.step("run", "Run the application");
        run_step.dependOn(&run_executable.step);
    }
}
