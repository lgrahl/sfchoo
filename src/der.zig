const std = @import("std");

const extension = @import("extension.zig");
const integer = @import("integer.zig");

pub const Tag = enum(u8) {
    const Class = enum(u8) {
        universal = 0,
        application = 1,
        context_specific = 2,
        private = 3,
    };

    fn class(comptime class_: Class) u8 {
        return @backingInt(class_) << 6;
    }

    fn constructed(comptime value: bool) u8 {
        return @as(u8, @intFromBool(value)) << 5;
    }

    u_integer = class(.universal) | constructed(false) | 2,
    u_bitstring = class(.universal) | constructed(false) | 3,
    u_oid = class(.universal) | constructed(false) | 6,
    u_string_utf8 = class(.universal) | constructed(false) | 12,
    u_utc_time = class(.universal) | constructed(false) | 23,
    u_c_sequence = class(.universal) | constructed(true) | 16,
    u_c_set = class(.universal) | constructed(true) | 17,
    cs_c_version = class(.context_specific) | constructed(true),
    _,
};

pub const TagLength = struct {
    pub const length_short = 2;

    tag: Tag,
    length: usize,

    pub fn decode(reader: *std.Io.Reader) error{ ReadFailed, EndOfStream, UnsupportedLength }!@This() {
        const tag_length = try reader.takeStruct(packed struct { length: u8, tag: Tag }, .big);

        // Short form, ezy!
        if (tag_length.length < 0x80) {
            return .{ .tag = tag_length.tag, .length = tag_length.length };
        }

        // Long form.
        const length = switch (tag_length.length & ~@as(u8, 0x80)) {
            inline 1, 2 => |length_length| try reader.takeInt(@Int(.unsigned, length_length * 8), .big),
            else => return error.UnsupportedLength,
        };
        return .{ .tag = tag_length.tag, .length = length };
    }

    pub fn encode(self: @This(), writer: *std.Io.Writer) error{ WriteFailed, UnsupportedLength }!void {
        // Short form, ezy!
        if (self.length < 0x80) {
            try writer.writeStruct(
                @as(
                    packed struct { length: u8, tag: Tag },
                    .{ .tag = self.tag, .length = @intCast(self.length) },
                ),
                .big,
            );
            return;
        }

        // Long form. Calculate the amount of bits we need here and encode accordingly.
        const length_length: u8 = @intCast((integer.bitsRequired(self.length) + 7) / 8);
        try writer.writeStruct(
            @as(
                packed struct { length_length: u8, tag: Tag },
                .{ .tag = self.tag, .length_length = 0x80 | length_length },
            ),
            .big,
        );
        switch (length_length) {
            inline 1, 2 => |length_length_| {
                try writer.writeInt(@Int(.unsigned, length_length_ * 8), @intCast(self.length), .big);
            },
            else => return error.UnsupportedLength,
        }
    }
};

pub const TagLengthValue = struct {
    tag_length: TagLength,
    value: []const u8,

    pub fn decode(reader: *std.Io.Reader) error{ ReadFailed, EndOfStream, UnsupportedLength }!@This() {
        const tag_length = try TagLength.decode(reader);
        const value = try reader.take(tag_length.length);
        return .{ .tag_length = tag_length, .value = value };
    }
};

pub const composable = struct {
    pub fn TagLength(tag: Tag, length: usize) type {
        std.debug.assert(length > 0);

        // Short form, ezy!
        if (length < 0x80) {
            return packed struct {
                length: u8 = length,
                tag: u8 = @bitCast(tag),
            };
        }

        // Long form. Calculate the amount of bits we need here and encode accordingly.
        const Length = std.math.ByteAlignedInt(@Int(.unsigned, integer.bitsRequired(length)));
        return packed struct {
            length: Length = length,
            length_length: u8 = 0x80 | @divExact(@bitSizeOf(Length), 8),
            tag: u8 = @bitCast(tag),
        };
    }

    pub fn TagLengthValue(tag: Tag, value: anytype) type {
        const info = @typeInfo(@TypeOf(value));
        const EncodedValue = switch (info) {
            .type => value,
            .@"struct" => |struct_| blk: {
                std.debug.assert(struct_.layout == .@"packed");
                break :blk @TypeOf(value);
            },
            .pointer => |pointer| blk: {
                const array = @typeInfo(pointer.child).array;
                break :blk @Int(.unsigned, @bitSizeOf(array.child) * array.len);
            },
            .comptime_int => std.math.ByteAlignedInt(@Int(.unsigned, integer.bitsRequired(value))),
            else => @compileError("Only types, packed structs, pointer to arrays and comptime int values are allowed"),
        };
        std.debug.assert(@bitSizeOf(EncodedValue) >= 8);

        // Determine the length and the value, then pack them all together.
        const length_ = @divExact(@bitSizeOf(EncodedValue), 8);
        const TagLength_ = composable.TagLength(tag, length_);
        if (info == .type) {
            return packed struct {
                value: EncodedValue,
                tag_length: TagLength_ = .{},

                pub const length = @divExact(@bitSizeOf(@This()), 8);
            };
        }
        const encoded_value = switch (info) {
            .pointer => std.mem.readInt(EncodedValue, value, .big),
            .@"struct", .comptime_int => value,
            else => unreachable,
        };
        return packed struct {
            value: EncodedValue = encoded_value,
            tag_length: TagLength_ = .{},

            pub const length = @divExact(@bitSizeOf(@This()), 8);
        };
    }
};

pub const DateTime = struct {
    year: u16,
    month: u8,
    day: u8,

    pub const Encoded = packed struct {
        value: packed struct {
            timezone: u8 = 'Z',
            second: u16 = '0' << 8 | '0',
            minute: u16 = '0' << 8 | '0',
            hour: u16 = '0' << 8 | '0',
            day: u16,
            month: u16,
            year: u16,
        },
        tag_length: composable.TagLength(.u_utc_time, 13) = .{},
    };

    pub fn fromTimestamp(timestamp: std.Io.Clock.Timestamp) @This() {
        const epoch_seconds = std.time.epoch.EpochSeconds{
            .secs = @intCast(timestamp.raw.toSeconds()),
        };
        const year_and_day = epoch_seconds.getEpochDay().calculateYearDay();
        const month_and_day = year_and_day.calculateMonthDay();
        return .{
            .year = year_and_day.year,
            .month = month_and_day.month.numeric(),
            .day = month_and_day.day_index + 1,
        };
    }

    pub fn spanUntil10Days(
        timestamp: std.Io.Clock.Timestamp,
    ) struct { @This(), @This() } {
        return .{
            fromTimestamp(timestamp),
            fromTimestamp(
                timestamp.addDuration(std.Io.Clock.Duration{
                    .raw = std.Io.Duration.fromSeconds(60 * 60 * 24 * 10),
                    .clock = .real,
                }),
            ),
        };
    }

    pub fn encode(self: @This()) Encoded {
        const year = std.fmt.digits2(@intCast(self.year % 100));
        const month = std.fmt.digits2(self.month);
        const day = std.fmt.digits2(self.day);
        return .{ .value = .{
            .year = @as(u16, year[0]) << 8 | year[1],
            .month = @as(u16, month[0]) << 8 | month[1],
            .day = @as(u16, day[0]) << 8 | day[1],
        } };
    }
};
