const std = @import("std");

const format = @import("format.zig");
const packet = @import("packet.zig");
const protocol = @import("protocol/protocol.zig");

const Connection = struct {
    const log = std.log.scoped(.connection);

    const Timer = struct {
        // Turns out `socket.receiveTimeout` sometimes considers a deadline reached before it's actually reached.
        // We'll add 1ms of tolerance, so all our timers are allowed to fire 1ms early.
        const tolerance = std.Io.Clock.Duration{ .clock = .boot, .raw = .fromMilliseconds(1) };

        dtls: ?std.Io.Clock.Timestamp = null,

        inline fn updateDtls(self: *@This(), io: std.Io, timer: protocol.dtls.Timer) void {
            switch (timer) {
                .unchanged => {},
                .remove => self.dtls = null,
                .set => |duration| self.dtls = std.Io.Clock.Timestamp.fromNow(io, duration),
            }
        }

        inline fn fired(io: std.Io, maybe_deadline: ?std.Io.Clock.Timestamp) bool {
            const deadline = maybe_deadline orelse return false;
            const now_with_tolerance = std.Io.Clock.Timestamp.now(io, .boot).addDuration(tolerance);
            return deadline.compare(.lte, now_with_tolerance);
        }

        inline fn timeout(self: @This()) std.Io.Timeout {
            const maybe_timestamp = self.dtls;
            const timestamp = maybe_timestamp orelse return .none;
            return .{ .deadline = timestamp };
        }
    };

    ice: protocol.ice.IceTransport,
    dtls: protocol.dtls.DtlsTransport,
    timer: Timer = .{},

    fn init(allocator: std.mem.Allocator, io: std.Io, dtls_secrets_writer: ?*std.Io.Writer) error{OutOfMemory}!@This() {
        return .{
            .ice = protocol.ice.IceTransport{
                .username = "vega:vega",
                .password = "vegamausschnurpstherum",
            },
            .dtls = try protocol.dtls.DtlsTransport.init(
                allocator,
                io,
                dtls_secrets_writer,
                .server,
            ),
        };
    }

    fn deinit(self: @This()) void {
        self.dtls.deinit();
    }

    fn outgoingPacket(self: @This(), maybe_outgoing_writers: ?[2]?std.Io.Writer) ?packet.OutgoingPacket {
        const to_address = self.ice.to orelse {
            log.debug("Cannot handle packet before ICE is established", .{});
            return null;
        };
        return if (maybe_outgoing_writers) |outgoing_writers| .{
            .to = to_address,
            .writers = outgoing_writers,
        } else null;
    }

    fn handleTimeout(
        self: *@This(),
        io: std.Io,
        outgoing_buffers: *[2][packet.OutgoingPacket.capacity]u8,
    ) !?packet.OutgoingPacket {
        if (Timer.fired(io, self.timer.dtls)) {
            const timer, const outgoing_writers = try self.dtls.handleTimeout(outgoing_buffers);
            self.timer.updateDtls(io, timer);
            return self.outgoingPacket(outgoing_writers);
        }
        return null;
    }

    const PacketHandler = struct {
        const Result = struct {
            outgoing: ?packet.OutgoingPacket = null,
            done: bool,
        };

        const ProcessingState = union(enum) {
            dtls: protocol.dtls.PacketProcessingState,
        };

        incoming: *packet.IncomingPacket,
        state: ?ProcessingState = null,

        fn handle(
            self: *@This(),
            io: std.Io,
            connection: *Connection,
            outgoing_buffers: *[2][packet.OutgoingPacket.capacity]u8,
        ) !Result {
            // Determine the initial processing state for the packet, or handle it immediately if
            // the transport does not require multi-stage packet handling.
            var state = self.state orelse state: {
                const first_byte = self.incoming.reader.peekByte() catch {
                    log.debug("Discarding empty packet", .{});
                    return .{ .done = true };
                };
                self.state = switch (first_byte) {
                    0x00...0x01 => {
                        log.debug("Handling as ICE packet", .{});
                        return .{
                            .outgoing = connection.ice.handleMessage(
                                self.incoming,
                                &outgoing_buffers[0],
                            ),
                            .done = true,
                        };
                    },

                    0x15...0x16, 0x20...0x3f => .{ .dtls = .pending_record },

                    else => {
                        log.debug("Discarding unknown packet (first-byte={x})", .{first_byte});
                        return .{ .done = true };
                    },
                };
                break :state self.state.?;
            };

            // Any transports from this point on require a destination IP address for outgoing
            // packets, so ensure we have that.
            if (connection.ice.to == null) {
                log.warn("TODO: REMOVE HACK TO NOT REQUIRE ICE", .{});
                connection.ice.to = self.incoming.from; // TODO: REMOVE
            }
            const to_address = connection.ice.to orelse {
                log.debug("Cannot handle packet before ICE is established", .{});
                return .{ .done = true };
            };

            // Call the transport with the current processing state.
            switch (state) {
                .dtls => |*processing_state| {
                    // Handle DTLS data.
                    log.debug("Handling as DTLS packet (processing-state={s})", .{@tagName(processing_state.*)});
                    const result = connection.dtls.handleData(
                        &self.incoming.reader,
                        processing_state,
                        outgoing_buffers,
                    ) catch |err| {
                        log.info("Aborting connection by DTLS (cause={s})", .{@errorName(err)});
                        return err;
                    };

                    // Update the processing state.
                    processing_state.* = result.processing_state;

                    // Update the timer, if needed.
                    connection.timer.updateDtls(io, result.timer);

                    return .{
                        .outgoing = if (result.outgoing_writers) |outgoing_writers| .{
                            .to = to_address,
                            .writers = outgoing_writers,
                        } else null,
                        .done = processing_state.* == .done,
                    };
                },
            }
        }
    };
};

fn serve(allocator: std.mem.Allocator, io: std.Io, dtls_secrets_writer: ?*std.Io.Writer) !void {
    const log = std.log.scoped(.server);
    const address = try std.Io.net.IpAddress.parse("10.26.2.1", 4568);

    var socket = try address.bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer socket.close(io);
    log.info("Listening on {f}", .{address});

    var connection = try Connection.init(allocator, io, dtls_secrets_writer);
    defer connection.deinit();

    var incoming_buffer: [packet.IncomingPacket.capacity]u8 = undefined;
    var outgoing_buffers: [2][packet.OutgoingPacket.capacity]u8 = undefined;
    while (true) {
        // Receive an incoming message or handle a timeout.
        const timeout = connection.timer.timeout();
        const incoming_message = socket.receiveTimeout(
            io,
            &incoming_buffer,
            timeout,
        ) catch |err| if (err == error.Timeout) {
            // Handle the timeout and send any outgoing packets.
            log.debug("Timeout ({f})", .{format.Timeout.init(io, timeout)});
            const maybe_outgoing = try connection.handleTimeout(io, &outgoing_buffers);
            if (maybe_outgoing) |outgoing| try outgoing.send(log, io, socket);
            continue;
        } else return err;

        // Handle the received packet and send any outgoing packets.
        var incoming = packet.IncomingPacket.fromMessage(incoming_message);
        log.debug("Received packet (from={f}, length={d})", .{ incoming.from, incoming.reader.bufferedLen() });
        var incoming_packet_handler = Connection.PacketHandler{ .incoming = &incoming };
        while (true) {
            const result = try incoming_packet_handler.handle(io, &connection, &outgoing_buffers);
            if (result.outgoing) |outgoing| try outgoing.send(log, io, socket);
            if (result.done) break;
        }
    }
}

pub fn main(init: std.process.Init) !void {
    var dtls_secrets_writer = writer: {
        const file = try std.Io.Dir.createFileAbsolute(
            init.io,
            "/tmp/sslkeylog.log",
            .{ .truncate = false, .lock = .shared },
        );
        var writer = file.writer(init.io, try init.arena.allocator().alloc(u8, 512));
        try writer.seekTo(try file.length(init.io));
        break :writer writer;
    };

    try serve(std.heap.smp_allocator, init.io, &dtls_secrets_writer.interface);
}
