const std = @import("std");

const extension = @import("../extension.zig");
const format = @import("../format.zig");
const packet = @import("../packet.zig");

const MessageType = enum(u14) {
    binding_request = 0x0001,
    binding_response = 0x0101,
    _,
};

const MessageHeader = packed struct {
    transaction_id: u96,
    magic_cookie: u32 = expected_magic_cookie,
    length: u16,
    type: MessageType,
    magic_bits: u2 = expected_magic_bits,

    const expected_magic_bits: u2 = 0b00;
    const expected_magic_cookie: u32 = 0x2112a442;
    const header_length = @divExact(@bitSizeOf(@This()), 8);

    comptime {
        std.debug.assert(header_length == 20);
    }
};

const AttributeType = enum(u16) {
    username = 0x0006,
    use_candidate = 0x0025,
    xor_mapped_address = 0x0020,
    message_integrity_sha1 = 0x0008,
    message_integrity_sha256 = 0x001c,
    fingerprint = 0x8028,
    _,
};

const AttributeHeader = packed struct {
    length: u16,
    type: AttributeType,

    const header_length = @divExact(@bitSizeOf(@This()), 8);

    comptime {
        std.debug.assert(header_length == 4);
    }
};

const XorMappedAddressHeader = packed struct {
    xor_port: u16,
    family: Family,
    reserved: u8 = 0x00,

    const header_length = @divExact(@bitSizeOf(@This()), 8);

    const Family = enum(u8) {
        ip4 = 0x01,
        ip6 = 0x02,
    };

    comptime {
        std.debug.assert(header_length == 4);
    }

    fn xorPort(port: u16) u16 {
        return port ^ @as(u16, @truncate(MessageHeader.expected_magic_cookie >> 16));
    }

    fn xorIp4(address: std.Io.net.Ip4Address) u32 {
        const address_int = std.mem.readInt(u32, &address.bytes, .big);
        return address_int ^ MessageHeader.expected_magic_cookie;
    }

    fn xorIp6(transaction_id: u96, address: std.Io.net.Ip6Address) u128 {
        const address_int = std.mem.readInt(u128, &address.bytes, .big);
        return address_int ^
            @as(u128, MessageHeader.expected_magic_cookie) << 96 |
            @as(u128, transaction_id);
    }
};

const MessageIntegrity = struct {
    position: struct { u16, u16 },
    scheme: enum { sha1, sha256 },

    const VerifyFn = *const fn (
        position: struct { u16, u16 },
        password: []const u8,
        packet_data: []const u8,
    ) error{InvalidMessageIntegrity}!void;

    fn Calculator(comptime Hmac: type) type {
        return struct {
            fn calculate(mac: *[Hmac.mac_length]u8, position: struct { u16, u16 }, password: []const u8, packet_data: []const u8) void {
                var hmac = Hmac.init(password);

                // Add the whole STUN packet including all attributes **before** the HMAC. The length needs to
                // be patched to make it look like as if the message integrity attribute was present (but no
                // attributes thereafter).
                hmac.update(packet_data[0..2]);
                var length: [2]u8 = undefined;
                std.mem.writeInt(u16, &length, position.@"1" - MessageHeader.header_length, .big);
                hmac.update(&length);
                hmac.update(packet_data[4..position.@"0"]);

                // Extract HMAC value.
                hmac.final(mac);
            }

            fn verify(position: struct { u16, u16 }, password: []const u8, packet_data: []const u8) !void {
                // Calculate and compare HMAC.
                var mac: [Hmac.mac_length]u8 = undefined;
                calculate(&mac, position, password, packet_data);
                if (!std.mem.eql(
                    u8,
                    packet_data[position.@"0" + AttributeHeader.header_length .. position.@"1"],
                    &mac,
                )) {
                    return error.InvalidMessageIntegrity;
                }
            }
        };
    }

    fn verify(self: @This(), password: []const u8, packet_data: []const u8) !void {
        const verify_fn: VerifyFn = switch (self.scheme) {
            .sha1 => Calculator(std.crypto.auth.hmac.HmacSha1).verify,
            .sha256 => Calculator(std.crypto.auth.hmac.sha2.HmacSha256).verify,
        };
        return verify_fn(self.position, password, packet_data);
    }
};

const fingerprint_value_length = 4;

/// CRC-32/ISO-HDLC, modified for usage in STUN fingerprints.
const Crc32Stun = std.hash.crc.Generic(u32, .{
    .polynomial = 0x04c11db7,
    .initial = 0xffffffff,
    .reflect_input = true,
    .reflect_output = true,
    // The original XorOut of CRC-32 (0xffffffff) XOR-ed with the STUN fingerprint XOR constant
    // (0x5354554e).
    .xor_output = 0xacabaab1,
});
test "CRC32 for STUN" {
    try std.testing.expectEqual(0x98a06c68, Crc32Stun.hash("123456789"));
}

pub const IceTransport = struct {
    username: []const u8,
    password: []const u8,
    to: ?std.Io.net.IpAddress = null,

    const log = std.log.scoped(.ice);

    // TODO: Return errors and log in the calling function instead for better testability.
    pub fn handleMessage(
        self: *@This(),
        incoming: *packet.IncomingPacket,
        outgoing_buffer: *[packet.OutgoingPacket.capacity]u8,
    ) ?packet.OutgoingPacket {
        // Decode and validate the header.
        const incoming_message_header = incoming.reader.takeStruct(MessageHeader, .big) catch {
            log.debug("Discarding packet with incomplete message header", .{});
            return null;
        };
        if (incoming_message_header.magic_bits != MessageHeader.expected_magic_bits or
            incoming_message_header.magic_cookie != MessageHeader.expected_magic_cookie)
        {
            log.debug("Discarding packet with invalid magic values", .{});
            return null;
        }

        // Ignore anything but STUN binding requests.
        if (incoming_message_header.type != .binding_request) {
            log.debug("Discarding packet that is not a binding request", .{});
            return null;
        }

        // Validate the length.
        if (incoming_message_header.length != incoming.reader.bufferedLen()) {
            log.debug("Discarding packet with invalid payload length", .{});
            return null;
        }

        const ParseState = struct {
            use_candidate: bool = false,
            username_verified: bool = false,
            message_integrity: ?MessageIntegrity = null,
        };
        var state = ParseState{};

        // Parse attributes
        while (incoming.reader.bufferedLen() >= AttributeHeader.header_length) {
            const start: u16 = @intCast(incoming.reader.seek);

            // Decode the attribute header.
            const attribute_header = incoming.reader.takeStruct(AttributeHeader, .big) catch unreachable;

            // No packet may follow message integrity other than other forms of message integrity and the
            // fingerprint (which we ignore).
            if (state.message_integrity != null) {
                switch (attribute_header.type) {
                    .message_integrity_sha1, .message_integrity_sha256, .fingerprint => {},
                    else => {
                        log.debug("Discarding packet with unexpected attribute after message integrity attribute", .{});
                        return null;
                    },
                }
            }

            // Validate attribute length.
            if (attribute_header.length > incoming.reader.bufferedLen()) {
                log.debug("Discarding packet with invalid attribute length", .{});
                return null;
            }

            // Parse value by type (or discard it).
            //
            // Note 1: Attributes are split into so called 'comprehension-required' (0x0000..0x7fff) and
            // 'comprehension-optional' (0x8000..0xffff) types. Technically, we are inclined to understand the
            // former and fail if we don't. But pfft.
            //
            // Note 2: We do accept multiple message integrity attributes here of the same kind, even though
            // that is technically bogus. But whatever, it doesn't hurt.
            switch (attribute_header.type) {
                .username => {
                    // Validate username length.
                    if (attribute_header.length != self.username.len) {
                        log.debug("Discarding packet with invalid 'username' attribute", .{});
                        return null;
                    }

                    // Compare username.
                    const username = incoming.reader.take(attribute_header.length) catch unreachable;
                    if (!std.mem.eql(u8, username, self.username)) {
                        log.debug("Discarding packet with unexpected 'username' attribute", .{});
                        return null;
                    }

                    // Username has been verified.
                    state.username_verified = true;
                },

                .use_candidate => {
                    // Validate length (i.e. 0).
                    if (attribute_header.length != 0) {
                        log.debug("Discarding packet with invalid 'use-candidate' attribute", .{});
                        return null;
                    }

                    // Source address should be used as destination.
                    state.use_candidate = true;
                },

                .message_integrity_sha1 => {
                    // Validate message integrity length.
                    if (attribute_header.length != std.crypto.auth.hmac.HmacSha1.mac_length) {
                        log.debug("Discarding packet with invalid 'message-integrity' (SHA1) attribute", .{});
                        return null;
                    }
                    incoming.reader.toss(attribute_header.length);

                    // Store for later integrity check. But prefer better schemes.
                    if (if (state.message_integrity) |mi| mi.scheme != .sha256 else true) {
                        state.message_integrity = .{
                            .position = .{ start, @intCast(incoming.reader.seek) },
                            .scheme = .sha1,
                        };
                    }
                },

                .message_integrity_sha256 => {
                    // Validate message integrity length.
                    //
                    // Note: There are truncated versions allowed of this one but we'll ignore those for now.
                    if (attribute_header.length != std.crypto.auth.hmac.sha2.HmacSha256.mac_length) {
                        log.debug("Discarding packet with invalid 'message-integrity' (SHA256) attribute", .{});
                        return null;
                    }
                    incoming.reader.toss(attribute_header.length);

                    // Store for later integrity check.
                    state.message_integrity = .{
                        .position = .{ start, @intCast(incoming.reader.seek) },
                        .scheme = .sha256,
                    };
                },

                .xor_mapped_address, .fingerprint, _ => {
                    incoming.reader.toss(attribute_header.length);
                },
            }

            // 4-byte align, discard padding.
            extension.Reader.discardUnaligned(&incoming.reader, 4) catch {
                log.debug("Discarding packet with invalid alignment", .{});
                return null;
            };
        }

        // Ensure we have verified the username
        if (!state.username_verified) {
            log.debug("Discarding packet with missing username attribute", .{});
            return null;
        }

        // Verify message integrity
        const message_integrity = state.message_integrity orelse {
            log.debug("Discarding packet with missing message integrity", .{});
            return null;
        };
        message_integrity.verify(self.password, incoming.reader.buffer) catch {
            log.debug("Discarding packet with invalid message integrity", .{});
            return null;
        };

        // Use candidate, if requested (or none present until now).
        if (self.to == null or state.use_candidate) {
            log.debug(
                "Switching candidate ({f} -> {f})",
                .{ format.OptionalIpAddress{ .ip = self.to }, incoming.from },
            );
            self.to = incoming.from;
        }

        // Create binding response from the request.
        //
        // Note: A STUN binding request must be responded to the original address, not the
        // selected candidate pair.
        var outgoing_writer = std.Io.Writer.fixed(outgoing_buffer);

        // Write the header. We'll write the correct length later.
        outgoing_writer.writeStruct(
            MessageHeader{
                .type = .binding_response,
                .length = 0,
                .transaction_id = incoming_message_header.transaction_id,
            },
            .big,
        ) catch unreachable;

        // Write the XOR mapped address attribute.
        switch (incoming.from) {
            inline else => |address, tag| {
                const family: XorMappedAddressHeader.Family, const xor_address = switch (tag) {
                    .ip4 => .{ .ip4, XorMappedAddressHeader.xorIp4(address) },
                    .ip6 => .{
                        .ip6,
                        XorMappedAddressHeader.xorIp6(
                            incoming_message_header.transaction_id,
                            address,
                        ),
                    },
                };
                outgoing_writer.writeStruct(
                    AttributeHeader{
                        .type = .xor_mapped_address,
                        .length = XorMappedAddressHeader.header_length + @sizeOf(@TypeOf(xor_address)),
                    },
                    .big,
                ) catch unreachable;
                outgoing_writer.writeStruct(
                    XorMappedAddressHeader{
                        .family = family,
                        .xor_port = XorMappedAddressHeader.xorPort(address.port),
                    },
                    .big,
                ) catch unreachable;
                outgoing_writer.writeInt(
                    @TypeOf(xor_address),
                    xor_address,
                    .big,
                ) catch unreachable;
            },
        }

        // Write the message integrity attribute.
        //
        // Note: We'll just write the SHA-1 variant for now since implementations would otherwise
        // freak out.
        {
            const start = outgoing_writer.end;
            outgoing_writer.writeStruct(
                AttributeHeader{
                    .type = .message_integrity_sha1,
                    .length = std.crypto.auth.hmac.HmacSha1.mac_length,
                },
                .big,
            ) catch unreachable;
            const position: struct { u16, u16 } = .{
                @intCast(start),
                @intCast(outgoing_writer.end + std.crypto.auth.hmac.HmacSha1.mac_length),
            };
            const mac_ptr = outgoing_writer.writableArray(
                std.crypto.auth.hmac.HmacSha1.mac_length,
            ) catch unreachable;
            MessageIntegrity.Calculator(std.crypto.auth.hmac.HmacSha1)
                .calculate(mac_ptr, position, self.password, outgoing_writer.buffer);
        }

        // Write the fingerprint attribute header.
        const fingerprint_start = outgoing_writer.end;
        outgoing_writer.writeStruct(
            AttributeHeader{ .type = .fingerprint, .length = fingerprint_value_length },
            .big,
        ) catch unreachable;

        // Write the final packet length, including the not yet fully written fingerprint attribute.
        std.mem.writeInt(
            u16,
            outgoing_writer.buffer[2..4],
            @intCast(outgoing_writer.end - MessageHeader.header_length + fingerprint_value_length),
            .big,
        );

        // Write the fingerprint attribute value (i.e. the CRC-32 checksum).
        outgoing_writer.writeInt(
            u32,
            Crc32Stun.hash(outgoing_writer.buffer[0..fingerprint_start]),
            .big,
        ) catch unreachable;

        // Phew, done
        return .{
            .to = incoming.from,
            .writers = .{ outgoing_writer, null },
        };
    }
};
