const std = @import("std");

pub const OptionalIpAddress = struct {
    ip: ?std.Io.net.IpAddress,

    pub fn format(self: @This(), writer: *std.Io.Writer) !void {
        return if (self.ip) |ip| ip.format(writer) else writer.writeAll("(none)");
    }
};

pub const Timeout = struct {
    timeout: std.Io.Timeout,
    now: ?std.Io.Clock.Timestamp,

    pub fn init(io: std.Io, timeout: std.Io.Timeout) @This() {
        return .{ .timeout = timeout, .now = switch (timeout) {
            .deadline => |deadline| std.Io.Clock.Timestamp.now(io, deadline.clock),
            else => null,
        } };
    }

    pub fn format(self: @This(), writer: *std.Io.Writer) !void {
        return switch (self.timeout) {
            .none => writer.writeAll("none"),
            .duration => |duration| writer.print("duration: {f}", .{duration.raw}),
            .deadline => |deadline| writer.print("deadline: {f}", .{deadline.durationTo(self.now.?).raw}),
        };
    }
};
