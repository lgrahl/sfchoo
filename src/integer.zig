const std = @import("std");

pub fn bitsRequired(value: anytype) usize {
    var remaining = value;
    var bits: usize = 0;
    while (remaining != 0) {
        remaining >>= 1;
        bits += 1;
    }
    return bits;
}

pub inline fn closest(
    value: anytype,
    truncated: anytype,
) @TypeOf(value) {
    comptime {
        std.debug.assert(@bitSizeOf(@TypeOf(truncated)) < @bitSizeOf(@TypeOf(value)));
    }
    const window: @TypeOf(value) = 1 << @bitSizeOf(@TypeOf(truncated));
    const candidate = (value & ~(window - 1)) | truncated;
    if (candidate == value) {
        return candidate;
    }
    if (candidate < value and value - candidate >= (window >> 1)) {
        return candidate +| window;
    }
    if (candidate > value and candidate - value > (window >> 1)) {
        return candidate -| window;
    }
    return candidate;
}

pub fn SequenceNumber(comptime T: type) type {
    return struct {
        value: T,

        pub inline fn peekNext(self: @This()) error{SequenceNumberOverflow}!T {
            return std.math.add(T, self.value, 1) catch return error.SequenceNumberOverflow;
        }

        pub inline fn next(self: *@This()) error{SequenceNumberOverflow}!T {
            const value = self.value;
            self.value = try self.peekNext();
            return value;
        }

        pub inline fn advanceTo(self: *@This(), value: T) T {
            if (self.value < value) {
                self.value = value;
            }
            return self.value;
        }
    };
}
