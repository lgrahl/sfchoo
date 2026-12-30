const std = @import("std");

pub const IncomingPacket = struct {
    from: std.Io.net.IpAddress,
    reader: std.Io.Reader,

    pub const capacity = 2048;

    pub fn fromMessage(incoming: std.Io.net.IncomingMessage) @This() {
        return IncomingPacket{
            .from = incoming.from,
            .reader = std.Io.Reader.fixed(incoming.data),
        };
    }

    pub fn format(self: @This(), writer: *std.Io.Writer) !void {
        return writer.print("IncomingPacket(from={f}, length={d})", .{ self.from, self.reader.end });
    }
};

pub const OutgoingPacket = struct {
    to: std.Io.net.IpAddress,
    writers: [2]?std.Io.Writer,

    pub const capacity = 1200;

    pub fn from(maybe_to: ?std.Io.net.IpAddress, writers: [2]?std.Io.Writer) ?@This() {
        // Shortcut for no-ops.
        if (writers[0] == null) return null;

        // Ensure we have a destination address.
        const to_address = maybe_to orelse return null;
        return .{ .to = to_address, .writers = writers };
    }

    pub fn send(self: @This(), log: anytype, io: std.Io, socket: std.Io.net.Socket) !void {
        // Shortcut for no-ops.
        if (self.writers[0] == null) return;

        // Convert to outgoing messages
        var messages_buffer: [2]std.Io.net.OutgoingMessage = undefined;
        const messages, const total_length = messages: {
            var count: usize = 0;
            var total_length: usize = 0;
            inline for (self.writers, &messages_buffer) |maybe_writer, *message| {
                const writer = maybe_writer orelse break;
                const data = writer.buffered();
                std.debug.assert(data.len != 0);
                message.* = .{ .address = &self.to, .data_ptr = data.ptr, .data_len = data.len };
                count += 1;
                total_length += data.len;
            }
            break :messages .{ messages_buffer[0..count], total_length };
        };

        // Send as many.
        log.debug("Sending {d} packet(s) (to={f}, length={d})", .{ messages.len, self.to, total_length });
        const maybe_err, const n_sent = socket.sendManyTimeout(io, messages, .{}, .none);
        if (maybe_err) |err| return err;
        std.debug.assert(n_sent == messages.len);
    }
};
