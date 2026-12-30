const builtin = @import("builtin");
const std = @import("std");

pub const meta = struct {
    pub fn unionMap(T: type, source: anytype) T {
        return switch (source) {
            inline else => |value, tag| @unionInit(T, @tagName(tag), value),
        };
    }
};

pub const mem = struct {
    const native_endian = std.builtin.target.cpu.arch.endian();

    pub fn writeStruct(
        comptime T: type,
        buffer: *[@divExact(@bitSizeOf(T), 8)]u8,
        value: anytype,
        endian: std.lang.Endian,
    ) void {
        const IntType = std.math.ByteAlignedInt(@Int(.unsigned, @bitSizeOf(T)));
        switch (@typeInfo(@TypeOf(value))) {
            .@"struct" => |struct_| {
                if (struct_.layout != .@"packed") {
                    @compileError("not a packed struct");
                }
                std.mem.writeInt(IntType, buffer, @bitCast(value), endian);
            },
            else => @compileError("not a packed struct"),
        }
    }
};

pub const Reader = struct {
    pub fn discardUnaligned(reader: *std.Io.Reader, comptime alignment: usize) std.Io.Reader.Error!void {
        const n = std.mem.alignForward(usize, reader.seek, alignment) - reader.seek;
        return reader.discardAll(n);
    }

    pub fn takeIntArray(
        reader: *std.Io.Reader,
        comptime T: type,
        comptime endian: std.builtin.Endian,
        n: usize,
    ) std.Io.Reader.Error![]align(1) T {
        const bytes = try reader.take(n * @divExact(@typeInfo(T).int.bits, 8));
        const slice: []align(1) T = @ptrCast(bytes);
        if (endian != builtin.cpu.arch.endian()) {
            for (slice) |*value| std.mem.byteSwapAligned(T, .@"1", value);
        }
        return slice;
    }
};

pub const Writer = struct {
    /// Asserts the caller has knowledge that the buffer is fixed and not drained.
    pub fn writerAt(writer: std.Io.Writer, offset: usize) !std.Io.Writer {
        std.debug.assert(writer.vtable.flush == std.Io.Writer.noopFlush);
        if (offset > writer.end) {
            return error.EndOfBuffer;
        }
        return std.Io.Writer.fixed(writer.buffered()[offset..]);
    }

    pub fn writeEnum(writer: *std.Io.Writer, value: anytype, endian: std.builtin.Endian) error{WriteFailed}!void {
        const Tag = @typeInfo(@TypeOf(value)).@"enum".tag_type;
        return writer.writeInt(Tag, @bitCast(value), endian);
    }

    pub fn fillUnaligned(writer: *std.Io.Writer, comptime alignment: usize, value: u8) error{WriteFailed}!void {
        const n = std.mem.alignForward(usize, writer.end, alignment) - writer.end;
        const data = try writer.writableSlice(n);
        @memset(data, value);
    }
};
