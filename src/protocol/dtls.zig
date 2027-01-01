const std = @import("std");

const der = @import("../der.zig");
const extension = @import("../extension.zig");
const integer = @import("../integer.zig");
const packet = @import("../packet.zig");
const x509 = @import("../x509.zig");

const Role = enum {
    client,
    server,
};

const ProtocolVersion = enum(u16) {
    dtls_1_0 = 0xfeff,
    dtls_1_2 = 0xfefd,
    dtls_1_3 = 0xfefc,
    _,
};

const ContentType = enum(u8) {
    alert = 21,
    handshake = 22,
    application_data = 23,
    ack = 26,
    _,
};

const RecordSequenceNumber = struct {
    const Local = struct {
        const Value = struct { value: u48 };
        const Counter = struct { counter: integer.SequenceNumberCounter(Value) };
    };
    const Remote = struct {
        const Value = struct { value: u48 };
        const Counter = struct { counter: integer.SequenceNumberCounter(Value) };
    };
};

const MessageSequenceNumber = struct {
    const Local = struct {
        const Value = struct { value: u48 };
        const Counter = struct { counter: integer.SequenceNumberCounter(Value) };
    };
};

const Record = union(enum) {
    const LegacyHeader = packed struct {
        length: u16,
        sequence_number: u48,
        epoch: u16,
        legacy_version: ProtocolVersion = .dtls_1_2,
        type: ContentType,

        const sequence_number_range = .{ 5, 11 };
    };

    const UnifiedHeader = struct {
        // Per RFC 9147, sec 4
        //
        // 0 1 2 3 4 5 6 7
        // +-+-+-+-+-+-+-+-+
        // |0|0|1|C|S|L|E E|
        // +-+-+-+-+-+-+-+-+
        // | Connection ID |   Legend:
        // | (if any,      |
        // /  length as    /   C   - Connection ID (CID) present
        // |  negotiated)  |   S   - Sequence number length
        // +-+-+-+-+-+-+-+-+   L   - Length present
        // |  8 or 16 bit  |   E   - Epoch
        // |Sequence Number|
        // +-+-+-+-+-+-+-+-+
        // | 16 bit Length |
        // | (if present)  |
        // +-+-+-+-+-+-+-+-+
        const Header = packed struct {
            truncated_epoch: u2,
            length_present: bool = false,
            truncated_sequence_number_length: enum(u1) { u8 = 0b0, u16 = 0b1 } = .u16,
            connection_id_present: bool = false,
            magic_bits: u3 = 0b001,
        };

        truncated_epoch: u2,
        truncated_sequence_number: union(enum) { u8: *[1]u8, u16: *[2]u8 },
        length: ?u16 = null,
        data: []const u8,

        // Note: The bit field is a u8, no connection ID will be used, sequence number will
        // always be encoded as u16, no length will be encoded, meaning the result is constant 3.
        const encoded_length = 3;

        fn decode(log: anytype, reader: *std.Io.Reader) !@This() {
            const start_offset = reader.seek;

            // Decode the header.
            const header = reader.takeStruct(Header, .big) catch {
                log.debug(
                    "Incomplete unified header (remaining-length={d})",
                    .{reader.bufferedLen()},
                );
                return error.IncompleteUnifiedHeader;
            };

            // We do not support connection IDs.
            if (header.connection_id_present) {
                return error.UnexpectedConnectionId;
            }

            // Decode the sequence number.
            const truncated_sequence_number = switch (header.truncated_sequence_number_length) {
                inline else => |tag| @unionInit(
                    @FieldType(@This(), "truncated_sequence_number"),
                    @tagName(tag),
                    (reader.takeArray(@as(usize, @backingInt(tag)) + 1) catch {
                        log.debug(
                            "Incomplete sequence number in unified header (remaining-length={d})",
                            .{reader.bufferedLen()},
                        );
                        return error.IncompleteSequenceNumber;
                    }),
                ),
            };

            // Decode the length (if any).
            const length = if (header.length_present) reader.takeInt(u16, .big) catch {
                log.debug(
                    "Incomplete length in unified header (remaining-length={d})",
                    .{reader.bufferedLen()},
                );
                return error.IncompleteLength;
            } else null;

            return .{
                .truncated_epoch = header.truncated_epoch,
                .truncated_sequence_number = truncated_sequence_number,
                .length = length,
                .data = reader.buffer[start_offset..reader.seek],
            };
        }

        inline fn unmaskTruncatedSequenceNumber(
            self: *@This(),
            sequence_number_mask: [2]u8,
        ) u16 {
            switch (self.truncated_sequence_number) {
                .u8 => |sequence_number| {
                    sequence_number[0] ^= sequence_number_mask[0];
                    return sequence_number[0];
                },
                .u16 => |sequence_number| {
                    sequence_number[0] ^= sequence_number_mask[0];
                    sequence_number[1] ^= sequence_number_mask[1];
                    return std.mem.readInt(u16, sequence_number, .big);
                },
            }
        }

        fn encode(
            buffer: *[encoded_length]u8,
            epoch: comptime_int,
            sequence_number: RecordSequenceNumber.Local.Value,
        ) void {
            // Encode the header.
            extension.mem.writeStruct(
                Header,
                buffer[0..1],
                Header{ .truncated_epoch = epoch },
                .big,
            );

            // Encode the sequence number.
            std.mem.writeInt(u16, buffer[1..], @truncate(sequence_number.value), .big);
        }

        inline fn maskTruncatedSequenceNumber(
            unified_header: *[encoded_length]u8,
            sequence_number_mask: [2]u8,
        ) void {
            unified_header[1] ^= sequence_number_mask[0];
            unified_header[2] ^= sequence_number_mask[1];
        }
    };

    const Legacy = struct {
        header: LegacyHeader,
        payload: []const u8,
    };

    const Unified = struct {
        header: UnifiedHeader,
        encrypted_payload_with_tag: []u8,

        fn decodeInnerPlaintext(
            payload: []u8,
        ) error{InvalidInnerPlaintext}!struct { ContentType, []u8 } {
            // Find the content type, discarding any padding zeroes.
            var iterator = std.mem.reverseIterator(payload);
            while (iterator.next()) |byte| {
                if (byte == 0x00) {
                    continue;
                }
                return .{ @bitCast(byte), payload[0..iterator.index] };
            }
            return error.InvalidInnerPlaintext;
        }
    };

    legacy: Legacy,
    unified: Unified,

    fn unexpectedContentType(log: anytype, content_type: ContentType) !noreturn {
        log.debug(
            "Unexpected content type {s}",
            .{std.enums.tagName(ContentType, content_type) orelse "?"},
        );
        return error.UnexpectedContentType;
    }

    fn unexpectedEpoch(log: anytype, epoch: u2) !noreturn {
        log.debug("Unexpected epoch {d}", .{epoch});
        return error.UnexpectedEpoch;
    }

    fn decode(log: anytype, reader: *std.Io.Reader) !@This() {
        const first_byte = reader.peekByte() catch return error.EmptyRecord;
        switch (first_byte) {
            0x20...0x3f => {
                // Decode unified header.
                const header = UnifiedHeader.decode(log, reader) catch {
                    log.debug(
                        "Invalid unified header (remaining-length={d})",
                        .{reader.bufferedLen()},
                    );
                    reader.seek = reader.end;
                    return error.InvalidUnifiedHeader;
                };

                // Extract the contained payload.
                //
                // Note: We do this ASAP so that any subsequent records may still be handled. Although
                // any processing errors will still result in the whole datagram being thrown away.
                const encrypted_payload_with_tag = payload: {
                    if (header.length) |length| {
                        break :payload reader.take(length) catch {
                            log.debug(
                                "Incomplete payload in unified record (announced-length={d}, remaining-length={d})",
                                .{ length, reader.bufferedLen() },
                            );
                            reader.seek = reader.end;
                            return error.IncompletePayload;
                        };
                    } else {
                        const remaining = reader.buffered();
                        reader.tossBuffered();
                        break :payload remaining;
                    }
                };

                // Only accept unified records for epoch 2+.
                //
                // Note: We do not reconstruct the epoch because we do not support rekeying, therefore
                // the full valid epoch range is fitting exactly into the truncated epoch value.
                if (header.truncated_epoch < 2) {
                    log.debug("Unexpected epoch {d} for unified record", .{header.truncated_epoch});
                    return error.UnexpectedEpoch;
                }

                return .{ .unified = .{
                    .header = header,
                    .encrypted_payload_with_tag = encrypted_payload_with_tag,
                } };
            },

            else => {
                // Decode legacy record header.
                const header = reader.takeStruct(LegacyHeader, .big) catch {
                    log.debug(
                        "Incomplete legacy record header (remaining-length={d})",
                        .{reader.bufferedLen()},
                    );
                    reader.seek = reader.end;
                    return error.IncompleteLegacyRecordHeader;
                };

                // Extract the contained payload.
                //
                // Note: We do this ASAP so that any subsequent records can still be handled.
                const payload = reader.take(header.length) catch {
                    log.debug(
                        "Incomplete payload in legacy record (announced-length={d}, remaining-length={d})",
                        .{ header.length, reader.bufferedLen() },
                    );
                    reader.seek = reader.end;
                    return error.IncompletePayload;
                };

                // Only accept legacy records for epoch 0.
                if (header.epoch != 0) {
                    log.debug("Unexpected epoch {d} for legacy record", .{header.epoch});
                    return error.UnexpectedEpoch;
                }

                return .{ .legacy = .{ .header = header, .payload = payload } };
            },
        }
    }
};

const handshake = struct {
    const random_length = 32;

    const entropy_length = random_length +
        std.crypto.dh.X25519.seed_length +
        std.crypto.kem.ml_kem.MLKem768.encaps_seed_length +
        std.crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair.seed_length +
        std.crypto.sign.ecdsa.EcdsaP256Sha256.noise_length;

    const CryptoMaterial = struct {
        started_at: std.Io.Clock.Timestamp,
        local_random: [random_length]u8,
        shared_secret_seeds: struct {
            x25519: [std.crypto.dh.X25519.seed_length]u8,
            ml_kem768: [std.crypto.kem.ml_kem.MLKem768.encaps_seed_length]u8,
        },
        p256_signing_key_seed: [std.crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair.seed_length]u8,
        p256_signature_noise: [std.crypto.sign.ecdsa.EcdsaP256Sha256.noise_length]u8,

        fn init(io: std.Io) @This() {
            var entropy_buffer: [entropy_length]u8 = undefined;
            io.random(&entropy_buffer);
            var entropy_reader = std.Io.Reader.fixed(&entropy_buffer);
            return .{
                .started_at = std.Io.Clock.Timestamp.now(io, .real),
                .local_random = (entropy_reader.takeArray(random_length) catch unreachable).*,
                .shared_secret_seeds = .{
                    .x25519 = (entropy_reader.takeArray(std.crypto.dh.X25519.seed_length) catch unreachable).*,
                    .ml_kem768 = (entropy_reader.takeArray(std.crypto.kem.ml_kem.MLKem768.encaps_seed_length) catch unreachable).*,
                },
                .p256_signing_key_seed = (entropy_reader.takeArray(std.crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair.seed_length) catch unreachable).*,
                .p256_signature_noise = (entropy_reader.takeArray(std.crypto.sign.ecdsa.EcdsaP256Sha256.noise_length) catch unreachable).*,
            };
        }
    };

    const MessageHeader = packed struct {
        fragment_length: u24,
        fragment_offset: u24 = 0,
        sequence_number: u16,
        length: u24,
        type: std.crypto.tls.HandshakeType,

        const header_length = @divExact(@bitSizeOf(@This()), 8);
    };

    const MessageFragment = struct {
        epoch: u2,
        header: MessageHeader,
        fragment: []const u8,

        fn decode(log: anytype, epoch: u2, reader: *std.Io.Reader) !@This() {
            // Decode header.
            const header = reader.takeStruct(MessageHeader, .big) catch {
                log.debug(
                    "Incomplete handshake header (remaining-length={d})",
                    .{reader.bufferedLen()},
                );
                return error.IncompleteHandshakeHeader;
            };

            // Take fragment.
            const fragment = reader.take(header.fragment_length) catch {
                log.debug(
                    "Incomplete fragment (announced-length={d}, remaining-length={d})",
                    .{ header.fragment_length, reader.bufferedLen() },
                );
                return error.IncompleteHandshakeFragment;
            };

            return .{ .epoch = epoch, .header = header, .fragment = fragment };
        }
    };

    const MessageReassembler = struct {
        buffer: *[buffer_length]u8,
        length: Length,
        offset: Length,

        const Length = u11;
        const buffer_length = 2048;

        comptime {
            std.debug.assert(std.math.maxInt(Length) + 1 == buffer_length);
        }

        const InitResult = union(enum) {
            done: []const u8,
            reassembler: MessageReassembler,
        };

        fn init(log: anytype, buffer: *[buffer_length]u8, message_fragment: MessageFragment) !InitResult {
            const header = message_fragment.header;
            const fragment = message_fragment.fragment;
            std.debug.assert(fragment.len == header.fragment_length);

            // Validate length.
            if (header.fragment_length == 0 or
                header.fragment_length > header.length or
                header.fragment_offset > header.fragment_length)
            {
                log.debug("Invalid fragment", .{});
                return error.InvalidFragment;
            }
            if (header.length > buffer_length) {
                log.debug(
                    "Oversized message (max={d}, announced={d})",
                    .{ buffer_length, header.length },
                );
                return error.OversizedMessage;
            }

            // Check if we can take a shortcut and skip reassembling.
            if (header.fragment_length == header.length) {
                return .{ .done = fragment };
            }

            // Create the reassembler with the initial fragment.
            @memcpy(buffer[0..fragment.len], fragment);
            log.debug("Initial handshake message fragment (offset={d}, length={d})", .{ fragment.len, header.length });
            return .{
                .reassembler = .{
                    .buffer = buffer,
                    .length = @intCast(header.length),
                    .offset = @intCast(fragment.len),
                },
            };
        }

        fn add(self: *@This(), log: anytype, message_fragment: MessageFragment) !?[]const u8 {
            const header = message_fragment.header;
            const fragment = message_fragment.fragment;
            std.debug.assert(fragment.len == header.fragment_length);
            std.debug.assert(self.offset < self.length);

            // Validate length and offset.
            //
            // Note: We are skipping some length checks here for simplicity since it shouldn't
            // matter, even though it technically violates the format.
            if (header.length != self.length or
                header.fragment_length == 0 or
                header.fragment_offset > self.offset or
                header.fragment_length > (self.length -| header.fragment_offset))
            {
                log.debug("Invalid fragment (current-offset={d})", .{self.offset});
                return error.InvalidFragment;
            }

            // Add to the buffer.
            //
            // Note: We're supporting fragment overlapping as mandated by the spec but do not
            // compare overlapped content. If it breaks, it breaks.
            @memcpy(self.buffer[header.fragment_offset..][0..fragment.len], fragment);
            self.offset = @as(@TypeOf(self.offset), @intCast(header.fragment_offset)) +
                @as(@TypeOf(self.offset), @intCast(fragment.len));

            // Check if we're done.
            if (self.offset < self.length) {
                log.debug("Added handshake message fragment (offset={d}, length={d})", .{ self.offset, self.length });
                return null;
            }
            log.debug("Reassembled handshake message (length={d})", .{self.length});
            return self.buffer[0..self.length];
        }

        fn initOrAdd(
            log: anytype,
            buffer: *[buffer_length]u8,
            maybe_reassembler: *?MessageReassembler,
            message_fragment: MessageFragment,
        ) !?[]const u8 {
            if (maybe_reassembler.*) |*reassembler| {
                return reassembler.add(log, message_fragment);
            }
            switch (try init(log, buffer, message_fragment)) {
                .done => |message| return message,
                .reassembler => |reassembler| {
                    maybe_reassembler.* = reassembler;
                    return null;
                },
            }
        }
    };

    const Context = struct {
        secrets_logger: ?crypto.SecretsLogger = null,
        message_reassembly_buffer: [MessageReassembler.buffer_length]u8 = undefined,
        local_record_counter: RecordSequenceNumber.Local.Counter =
            .{ .counter = .{ .value = .{ .value = 0 } } },
        remote_record_counter: RecordSequenceNumber.Remote.Counter =
            .{ .counter = .{ .value = .{ .value = 0 } } },
        remote_message_counter: MessageSequenceNumber.Local.Counter =
            .{ .counter = .{ .value = .{ .value = 0 } } },
    };

    const Payload = struct {
        epoch: u2,
        reader: std.Io.Reader,
    };

    const ProcessedRecord = struct {
        sequence_number: RecordSequenceNumber.Remote.Value,
        payload: union(enum) {
            handshake: Payload,
            acknowledgements: Payload,
            alert: []const u8,
        },

        inline fn payloadFromLegacy(
            comptime payload_tag: enum { handshake, acknowledgements },
            legacy_record: Record.Legacy,
        ) @This() {
            return .{
                .sequence_number = .{ .value = legacy_record.header.sequence_number },
                .payload = @unionInit(
                    @FieldType(@This(), "payload"),
                    @tagName(payload_tag),
                    .{
                        .epoch = 0,
                        .reader = std.Io.Reader.fixed(legacy_record.payload),
                    },
                ),
            };
        }

        inline fn payloadFromUnified(
            comptime payload_tag: enum { handshake, acknowledgements },
            unified_record: Record.Unified,
            sequence_number: RecordSequenceNumber.Remote.Value,
            payload: []const u8,
        ) @This() {
            return .{
                .sequence_number = sequence_number,
                .payload = @unionInit(
                    @FieldType(@This(), "payload"),
                    @tagName(payload_tag),
                    .{
                        .epoch = unified_record.header.truncated_epoch,
                        .reader = std.Io.Reader.fixed(payload),
                    },
                ),
            };
        }

        inline fn alertPayload(sequence_number: RecordSequenceNumber.Remote.Value, payload: []const u8) @This() {
            return .{
                .sequence_number = sequence_number,
                .payload = .{ .alert = payload },
            };
        }

        inline fn alertPayloadFromLegacy(legacy_record: Record.Legacy) @This() {
            return alertPayload(.{ .value = legacy_record.header.sequence_number }, legacy_record.payload);
        }
    };

    const RecordAcknowledgements = struct {
        epoch: u2,
        sequence_numbers: []align(1) const u48,

        fn from(payload: *Payload) !@This() {
            payload.reader.discardAll(2) catch return error.InvalidAckRecord;
            const n_sequence_numbers = std.math.divExact(usize, payload.reader.bufferedLen(), 6) catch
                return error.InvalidAckRecord;
            const sequence_numbers = extension.Reader
                .takeIntArray(&payload.reader, u48, .big, n_sequence_numbers) catch return error.InvalidAckRecord;
            return .{ .epoch = payload.epoch, .sequence_numbers = sequence_numbers };
        }
    };

    const fragments = struct {
        const CertificateVerifyHeader = packed struct {
            signature_length: u16,
            signature_algorithm: std.crypto.tls.SignatureScheme = .ecdsa_secp256r1_sha256,

            const length = @divExact(@bitSizeOf(@This()), 8);
        };
    };
};

const crypto = struct {
    const SecretsLogger = struct {
        writer: *std.Io.Writer,
        client_random: ?[handshake.random_length]u8 = null,

        const Kind = enum {
            handshake,
            application,
        };

        fn log(self: *@This(), role: Role, kind: Kind, secret: []const u8) error{WriteFailed}!void {
            const role_string = switch (role) {
                .client => "CLIENT",
                .server => "SERVER",
            };
            const kind_string = switch (kind) {
                .handshake => "HANDSHAKE_TRAFFIC_SECRET",
                .application => "TRAFFIC_SECRET_0",
            };
            try self.writer.print(
                "{s}_{s} ",
                .{ role_string, kind_string },
            );
            try self.writer.printHex(&self.client_random.?, .lower);
            try self.writer.writeByte(' ');
            try self.writer.printHex(secret, .lower);
            try self.writer.writeByte('\n');
            try self.writer.flush();
        }
    };

    fn hkdfExpandLabel(
        comptime Hkdf: type,
        key: [Hkdf.prk_length]u8,
        label: []const u8,
        context: []const u8,
        comptime output_length: usize,
    ) [output_length]u8 {
        const max_label_length = 255;
        const max_context_length = 255;
        const dtls_1_3 = "dtls13";
        std.debug.assert(label.len <= max_label_length - dtls_1_3.len);
        std.debug.assert(context.len <= max_context_length);
        var buffer: [2 + 1 + max_label_length + 1 + max_context_length]u8 = undefined;
        var writer = std.Io.Writer.fixed(&buffer);
        writer.writeInt(u16, output_length, .big) catch unreachable;
        writer.writeByte(@intCast(dtls_1_3.len + label.len)) catch unreachable;
        writer.writeAll(dtls_1_3) catch unreachable;
        writer.writeAll(label) catch unreachable;
        writer.writeByte(@intCast(context.len)) catch unreachable;
        writer.writeAll(context) catch unreachable;
        var output_buffer: [output_length]u8 = undefined;
        Hkdf.expand(
            &output_buffer,
            writer.buffered(),
            key,
        );
        return output_buffer;
    }

    fn Cipher(comptime AeadType: type, comptime Hkdf: type) type {
        const RoleCipher = struct {
            key: [Aead.key_length]u8,
            iv: [Aead.nonce_length]u8,
            sn: [Aead.key_length]u8,

            const Aead = AeadType;

            inline fn sequenceNumberMask(
                sn: [Aead.key_length]u8,
                encrypted_payload_with_tag: []const u8,
            ) error{PayloadTooShort}![2]u8 {
                return mask: switch (Aead) {
                    inline std.crypto.aead.aes_gcm.Aes128Gcm, std.crypto.aead.aes_gcm.Aes256Gcm => {
                        const Aes = switch (Aead) {
                            std.crypto.aead.aes_gcm.Aes128Gcm => std.crypto.core.aes.Aes128,
                            std.crypto.aead.aes_gcm.Aes256Gcm => std.crypto.core.aes.Aes256,
                            else => unreachable,
                        };
                        var mask_buffer: [Aes.block.block_length]u8 = undefined;
                        if (encrypted_payload_with_tag.len < Aes.block.block_length) {
                            return error.PayloadTooShort;
                        }
                        Aes.initEnc(sn).encrypt(&mask_buffer, encrypted_payload_with_tag[0..Aes.block.block_length]);
                        break :mask mask_buffer[0..2].*;
                    },
                    else => unreachable,
                };
            }

            inline fn nonce(
                iv: [Aead.nonce_length]u8,
                sequence_number: u48,
            ) [Aead.nonce_length]u8 {
                var padded_sequence_number: [Aead.nonce_length]u8 = @splat(0);
                std.mem.writeInt(u64, padded_sequence_number[(Aead.nonce_length - 8)..], sequence_number, .big);
                var nonce_: @Vector(Aead.nonce_length, u8) = iv;
                nonce_ ^= padded_sequence_number;
                return nonce_;
            }

            fn encrypt(
                self: @This(),
                sequence_number: RecordSequenceNumber.Local.Value,
                unified_header: *[Record.UnifiedHeader.encoded_length]u8,
                payload_writer: *std.Io.Writer,
            ) error{PayloadTooShort}!void {
                // Separate payload and tag.
                const payload = payload_writer.buffered()[Record.UnifiedHeader.encoded_length..];
                const tag = payload_writer.writableArray(Aead.tag_length) catch unreachable;

                // Encrypt.
                Aead.encrypt(payload, tag, payload, unified_header, nonce(self.iv, sequence_number.value), self.key);

                // Mask the sequence number.
                {
                    const sequence_number_mask = try sequenceNumberMask(
                        self.sn,
                        // SAFETY: We know the tag follows the payload in a contiguous buffer, so this is safe.
                        payload.ptr[0 .. payload.len + Aead.tag_length],
                    );
                    Record.UnifiedHeader.maskTruncatedSequenceNumber(unified_header, sequence_number_mask);
                }
            }

            fn decrypt(
                self: @This(),
                expected_sequence_number: RecordSequenceNumber.Remote.Value,
                unified_record: *Record.Unified,
            ) (error{PayloadTooShort} || std.crypto.errors.AuthenticationError)!struct { RecordSequenceNumber.Remote.Value, []u8 } {
                // Unmask and reconstruct the sequence number.
                const sequence_number = sequence_number: {
                    const sequence_number_mask = try sequenceNumberMask(self.sn, unified_record.encrypted_payload_with_tag);
                    const truncated_sequence_number = unified_record.header.unmaskTruncatedSequenceNumber(sequence_number_mask);
                    break :sequence_number integer.closest(expected_sequence_number.value, truncated_sequence_number);
                };

                // Separate payload and tag.
                if (unified_record.encrypted_payload_with_tag.len < Aead.tag_length) {
                    return error.PayloadTooShort;
                }
                const payload = unified_record.encrypted_payload_with_tag[0 .. unified_record.encrypted_payload_with_tag.len - Aead.tag_length];
                const tag = unified_record.encrypted_payload_with_tag[payload.len..][0..Aead.tag_length].*;

                // Decrypt.
                try Aead.decrypt(payload, payload, tag, unified_record.header.data, nonce(self.iv, sequence_number), self.key);
                return .{ .{ .value = sequence_number }, payload };
            }
        };

        return struct {
            client: RoleCipher,
            server: RoleCipher,

            fn derive(client_secret: [Hkdf.prk_length]u8, server_secret: [Hkdf.prk_length]u8) @This() {
                return .{
                    .client = .{
                        .key = hkdfExpandLabel(Hkdf, client_secret, "key", "", AeadType.key_length),
                        .iv = hkdfExpandLabel(Hkdf, client_secret, "iv", "", AeadType.nonce_length),
                        .sn = hkdfExpandLabel(Hkdf, client_secret, "sn", "", AeadType.key_length),
                    },
                    .server = .{
                        .key = hkdfExpandLabel(Hkdf, server_secret, "key", "", AeadType.key_length),
                        .iv = hkdfExpandLabel(Hkdf, server_secret, "iv", "", AeadType.nonce_length),
                        .sn = hkdfExpandLabel(Hkdf, server_secret, "sn", "", AeadType.key_length),
                    },
                };
            }

            fn select(self: @This(), role: Role) RoleCipher {
                return switch (role) {
                    inline .client => self.client,
                    inline .server => self.server,
                };
            }
        };
    }

    const Transcript = struct {
        fn Type(comptime Hash: type) type {
            return struct {
                hash: Hash,

                fn init() @This() {
                    return .{ .hash = Hash.init(.{}) };
                }

                fn update(self: *@This(), handshake_type: std.crypto.tls.HandshakeType, message_payloads: anytype) void {
                    // Per RFC 9147, sec 5.2 we need to do a TLS 1.3-style transcript, meaning
                    // disregarding fragments.
                    var length: u24 = 0;
                    inline for (message_payloads) |message_payload| {
                        length += @intCast(message_payload.len);
                    }
                    self.hash.update(
                        &([_]u8{@bitCast(handshake_type)} ++ std.crypto.tls.int(u24, length)),
                    );
                    inline for (message_payloads) |message_payload| {
                        self.hash.update(message_payload);
                    }
                }
            };
        }

        const Variant = CipherSuiteMap.TypeFor(.transcript);
    };

    const HandshakeCipher = struct {
        const CertificateVerifyData = struct {
            signature: []u8,

            fn prelude(
                comptime role: Role,
                handshake_cipher: crypto.HandshakeCipher.Variant,
                signer_or_verifier: anytype,
            ) void {
                signer_or_verifier.update(&@as([64]u8, @splat(0x20)));
                signer_or_verifier.update("TLS 1.3, ");
                signer_or_verifier.update(switch (role) {
                    inline .client => "client",
                    inline .server => "server",
                });
                signer_or_verifier.update(" CertificateVerify");
                signer_or_verifier.update(&[_]u8{0x00});
                signer_or_verifier.update(switch (handshake_cipher) {
                    inline else => |cipher| &cipher.transcript.hash.peek(),
                });
            }
        };

        fn FinishedKey(comptime Hash: type) type {
            const Hmac = std.crypto.auth.hmac.Hmac(Hash);

            return struct {
                client: [Hmac.mac_length]u8,
                server: [Hmac.mac_length]u8,

                fn verifyData(
                    self: @This(),
                    comptime role: Role,
                    transcript: Transcript.Type(Hash),
                ) [Hmac.mac_length]u8 {
                    var verify_data: [Hmac.mac_length]u8 = undefined;
                    Hmac.create(&verify_data, &transcript.hash.peek(), &switch (role) {
                        inline .client => self.client,
                        inline .server => self.server,
                    });
                    return verify_data;
                }
            };
        }

        fn Type(comptime Aead: type, comptime Hash: type) type {
            const Hmac = std.crypto.auth.hmac.Hmac(Hash);
            const Hkdf = std.crypto.kdf.hkdf.Hkdf(Hmac);
            const TranscriptType = Transcript.Type(Hash);
            const CipherType = Cipher(Aead, Hkdf);
            const FinishedKeyType = FinishedKey(Hash);

            return struct {
                transcript: TranscriptType,
                cipher: CipherType,
                finished_key: FinishedKeyType,
                main_secret: [Hkdf.prk_length]u8,

                fn derive(
                    transcript: TranscriptType,
                    shared_secret: []const u8,
                    secrets_logger: *?SecretsLogger,
                ) @This() {
                    const zeroes: [Hkdf.prk_length]u8 = @splat(0x00);

                    const cipher, const handshake_finished_key, const derived_handshake_secret = secrets: {
                        const empty_transcript_hash = hash: {
                            var hash = Hash.init(.{});
                            hash.update("");
                            break :hash hash.finalResult();
                        };

                        // Early Secret (no PSK).
                        const derived_early_secret = &hkdfExpandLabel(
                            Hkdf,
                            Hkdf.extract(&zeroes, &zeroes),
                            "derived",
                            &empty_transcript_hash,
                            Hkdf.prk_length,
                        );

                        // Handshake Secret.
                        const handshake_secret = Hkdf.extract(derived_early_secret, shared_secret);
                        const transcript_hash = transcript.hash.peek();
                        const client_handshake_secret = hkdfExpandLabel(
                            Hkdf,
                            handshake_secret,
                            "c hs traffic",
                            &transcript_hash,
                            Hkdf.prk_length,
                        );
                        const server_handshake_secret = hkdfExpandLabel(
                            Hkdf,
                            handshake_secret,
                            "s hs traffic",
                            &transcript_hash,
                            Hkdf.prk_length,
                        );
                        if (secrets_logger.*) |*logger| {
                            logger.log(.client, .handshake, &client_handshake_secret) catch unreachable;
                            logger.log(.server, .handshake, &server_handshake_secret) catch unreachable;
                        }
                        const finished_key = FinishedKeyType{
                            .client = hkdfExpandLabel(
                                Hkdf,
                                client_handshake_secret,
                                "finished",
                                "",
                                Hkdf.prk_length,
                            ),
                            .server = hkdfExpandLabel(
                                Hkdf,
                                server_handshake_secret,
                                "finished",
                                "",
                                Hkdf.prk_length,
                            ),
                        };
                        const derived_handshake_secret = &hkdfExpandLabel(
                            Hkdf,
                            handshake_secret,
                            "derived",
                            &empty_transcript_hash,
                            Hkdf.prk_length,
                        );
                        break :secrets .{
                            CipherType.derive(client_handshake_secret, server_handshake_secret),
                            finished_key,
                            derived_handshake_secret,
                        };
                    };

                    // Main Secret (for deriving application keys from later).
                    const main_secret = Hkdf.extract(derived_handshake_secret, &zeroes);

                    return .{
                        .transcript = transcript,
                        .cipher = cipher,
                        .finished_key = handshake_finished_key,
                        .main_secret = main_secret,
                    };
                }
            };
        }

        const Variant = CipherSuiteMap.TypeFor(.handshake_cipher);
    };

    const ApplicationCipher = struct {
        fn Type(comptime Aead: type, comptime Hash: type) type {
            const Hmac = std.crypto.auth.hmac.Hmac(Hash);
            const Hkdf = std.crypto.kdf.hkdf.Hkdf(Hmac);
            const TranscriptType = Transcript.Type(Hash);
            const CipherType = Cipher(Aead, Hkdf);

            return struct {
                cipher: CipherType,

                fn derive(
                    transcript: TranscriptType,
                    main_secret: [Hkdf.prk_length]u8,
                    secrets_logger: *?SecretsLogger,
                ) @This() {
                    const transcript_hash = transcript.hash.peek();
                    const client_application_secret = hkdfExpandLabel(
                        Hkdf,
                        main_secret,
                        "c ap traffic",
                        &transcript_hash,
                        Hkdf.prk_length,
                    );
                    const server_application_secret = hkdfExpandLabel(
                        Hkdf,
                        main_secret,
                        "s ap traffic",
                        &transcript_hash,
                        Hkdf.prk_length,
                    );
                    if (secrets_logger.*) |*logger| {
                        logger.log(.client, .application, &client_application_secret) catch unreachable;
                        logger.log(.server, .application, &server_application_secret) catch unreachable;
                    }
                    return .{ .cipher = CipherType.derive(
                        client_application_secret,
                        server_application_secret,
                    ) };
                }
            };
        }

        const Variant = CipherSuiteMap.TypeFor(.application_cipher);
    };

    const CipherSuiteMap = struct {
        const Kind = enum {
            transcript,
            handshake_cipher,
            application_cipher,
        };

        // IMPORTANT: This is also a priority map, first one is most preferred!
        const Types = union(enum) {
            AES_128_GCM_SHA256: struct { std.crypto.aead.aes_gcm.Aes128Gcm, std.crypto.hash.sha2.Sha256 },
            AES_256_GCM_SHA384: struct { std.crypto.aead.aes_gcm.Aes256Gcm, std.crypto.hash.sha2.Sha384 },
        };

        fn TypeFor(comptime kind: Kind) type {
            const info = @typeInfo(Types).@"union";

            const n_fields = info.field_names.len;
            var field_types: [n_fields]type = undefined;
            inline for (info.field_types, &field_types) |raw_field_type, *field_type| {
                const types = @typeInfo(raw_field_type).@"struct".field_types;
                const Aead = types[0];
                const Hash = types[1];
                field_type.* = switch (kind) {
                    .transcript => Transcript.Type(Hash),
                    .handshake_cipher => HandshakeCipher.Type(Aead, Hash),
                    .application_cipher => ApplicationCipher.Type(Aead, Hash),
                };
            }

            return @Union(
                .auto,
                info.tag_type,
                info.field_names,
                &field_types,
                &@as([n_fields]std.lang.Type.Union.FieldAttributes, @splat(.{})),
            );
        }
    };
};

const retransmission = struct {
    const Timer = union(enum) {
        unchanged,
        remove,
        set: std.Io.Clock.Duration,

        const default: @This() = .{ .set = .{ .clock = .boot, .raw = std.Io.Duration.fromMilliseconds(500) } };
    };

    const BufferedRecord = struct {
        // Acts as a circual buffer for sequence numbers.
        //
        // We can track up to 8 consecutive sequence numbers. If an ack refers something outside
        // of that window, we cannot associate it and will continue retransmitting the same record
        // (which isn't really a problem).
        //
        // Note: As a design decision of using a u8, the whole handshake must be finished within
        // 256 records, including those used for retransmissions. IMO, a reasonable assumption.
        const SequenceNumbers = struct {
            values: [8]u8 = @splat(0),
            position: u3 = 1, // wrapping at 8
            length: u3 = 0, // minus one, saturating at 7

            fn init(initial: u8) @This() {
                var numbers = @This(){};
                numbers.values[0] = initial;
                return numbers;
            }

            fn add(self: *@This(), value: u8) void {
                self.values[self.position] = value;
                self.position +%= 1;
                self.length +|= 1;
            }

            inline fn contains(self: @This(), value: anytype) bool {
                if (value > std.math.maxInt(u8)) return false;
                return std.mem.findScalar(u8, self.values[0 .. self.length + 1], @intCast(value)) != null;
            }

            inline fn containsAny(self: @This(), values: anytype) bool {
                for (values) |value| if (self.contains(value)) return true;
                return false;
            }
        };

        sequence_numbers: SequenceNumbers,
        buffer: [packet.OutgoingPacket.capacity]u8 = undefined,
        length: usize,

        fn from(
            sequence_number: RecordSequenceNumber.Local.Value,
            data: []const u8,
        ) error{RetryAttemptsExceeded}!@This() {
            if (sequence_number.value > std.math.maxInt(u8)) {
                return error.RetryAttemptsExceeded;
            }
            var record = BufferedRecord{
                .sequence_numbers = SequenceNumbers.init(@intCast(sequence_number.value)),
                .length = data.len,
            };
            @memcpy(record.buffer[0..data.len], data);
            return record;
        }

        fn retransmitEpoch0(
            self: *@This(),
            sequence_number_counter: *RecordSequenceNumber.Local.Counter,
            outgoing_buffer: *[packet.OutgoingPacket.capacity]u8,
        ) error{RetryAttemptsExceeded}!std.Io.Writer {
            const sequence_number = sequence_number_counter.counter.next() catch return error.RetryAttemptsExceeded;
            if (sequence_number.value > std.math.maxInt(u8)) return error.RetryAttemptsExceeded;
            var outgoing_writer = std.Io.Writer.fixed(outgoing_buffer);

            // Write buffered data and update the legacy header.
            outgoing_writer.writeAll(self.buffer[0..self.length]) catch unreachable;
            std.mem.writeInt(
                u48,
                outgoing_writer.buffered()[Record.LegacyHeader.sequence_number_range.@"0"..Record.LegacyHeader.sequence_number_range.@"1"],
                sequence_number.value,
                .big,
            );

            // Add the sequence number.
            self.sequence_numbers.add(@intCast(sequence_number.value));
            return outgoing_writer;
        }

        fn retransmitEpoch2(
            self: *@This(),
            comptime role: Role,
            sequence_number_counter: *RecordSequenceNumber.Local.Counter,
            handshake_cipher: crypto.HandshakeCipher.Variant,
            outgoing_buffer: *[packet.OutgoingPacket.capacity]u8,
        ) error{RetryAttemptsExceeded}!std.Io.Writer {
            const sequence_number = sequence_number_counter.counter.next() catch return error.RetryAttemptsExceeded;
            if (sequence_number.value > std.math.maxInt(u8)) return error.RetryAttemptsExceeded;
            var outgoing_writer = std.Io.Writer.fixed(outgoing_buffer);

            // Write buffered data.
            outgoing_writer.writeAll(self.buffer[0..self.length]) catch unreachable;

            // Update the unified header.
            const unified_header = outgoing_writer.buffered()[0..Record.UnifiedHeader.encoded_length];
            Record.UnifiedHeader.encode(unified_header, 2, sequence_number);

            // Encrypt handshake messages.
            switch (handshake_cipher) {
                inline else => |*handshake_cipher_| handshake_cipher_.cipher.select(role)
                    .encrypt(sequence_number, unified_header, &outgoing_writer) catch unreachable,
            }

            // Add the sequence number.
            self.sequence_numbers.add(@intCast(sequence_number.value));
            return outgoing_writer;
        }
    };
};

/// DRY abstractions that don't fit in any specific category above.
const state_common = struct {
    fn acceptEpoch2Payload(
        log: anytype,
        comptime role: Role,
        context: handshake.Context,
        handshake_cipher: crypto.HandshakeCipher.Variant,
        unified_record: *Record.Unified,
    ) !handshake.ProcessedRecord {
        const sequence_number, var payload = switch (handshake_cipher) {
            inline else => |*handshake_cipher_| try handshake_cipher_.cipher.select(role)
                .decrypt(context.remote_record_counter.counter.value, unified_record),
        };
        switch (unified_record.header.truncated_epoch) {
            2 => {},
            3 => try Record.unexpectedEpoch(log, unified_record.header.truncated_epoch),
            0, 1 => unreachable,
        }
        const content_type, payload = try Record.Unified.decodeInnerPlaintext(payload);
        switch (content_type) {
            .handshake => return handshake.ProcessedRecord
                .payloadFromUnified(.handshake, unified_record.*, sequence_number, payload),
            .ack => return handshake.ProcessedRecord
                .payloadFromUnified(.acknowledgements, unified_record.*, sequence_number, payload),
            .alert => return handshake.ProcessedRecord.alertPayload(sequence_number, payload),
            else => try Record.unexpectedContentType(log, content_type),
        }
    }
};

// We expect a client hello and will respond with either a hello retry request or server
// hello, [...], finished (aka flight 1).
const ServerExpectClientHello = struct {
    const log = std.log.scoped(.dtls_server_ch);

    const expected_epoch = 0;
    const expected_type = std.crypto.tls.HandshakeType.client_hello;

    const KeyShare = struct {
        x25519_public_key: [std.crypto.dh.X25519.public_length]u8,
        ml_kem768_public_key: std.crypto.kem.ml_kem.MLKem768.PublicKey,
    };

    const SrtpProtectionProfile = enum(u16) {
        SRTP_AES128_CM_HMAC_SHA1_80 = 0x0001,
        SRTP_AES128_CM_HMAC_SHA1_32 = 0x0002,
        SRTP_AEAD_AES_128_GCM = 0x0007,
        SRTP_AEAD_AES_256_GCM = 0x0008,
        _,
    };

    const SupportedVersionsExtension = packed struct {
        version_1: ProtocolVersion = .dtls_1_3,
        versions_length: u16 = 2,
        type: std.crypto.tls.ExtensionType = .supported_versions,

        const length = @divExact(@bitSizeOf(@This()), 8);
    };

    const Parameters = struct {
        supports_dtls_1_3: bool = false,
        supports_ecdsa_secp256r1_sha256_signature: bool = false,
        supports_x25519_ml_kem_768_group: bool = false,
        supports_srtp_aead_aes_128_gcm: bool = false,

        fn supported(self_: @This()) bool {
            return self_.supports_dtls_1_3 and
                self_.supports_ecdsa_secp256r1_sha256_signature and
                self_.supports_x25519_ml_kem_768_group and
                self_.supports_srtp_aead_aes_128_gcm;
        }
    };

    const Retransmitter = struct {
        epoch_0_record: ?retransmission.BufferedRecord,
        epoch_2_record: ?retransmission.BufferedRecord,

        fn retransmit(
            self: *@This(),
            sequence_number_counter: *RecordSequenceNumber.Local.Counter,
            handshake_cipher: crypto.HandshakeCipher.Variant,
            maybe_acknowledgements: ?handshake.RecordAcknowledgements,
            outgoing_buffers: *[2][packet.OutgoingPacket.capacity]u8,
        ) ![2]?std.Io.Writer {
            // Handle any acknowledgements.
            if (maybe_acknowledgements) |acknowledgements| {
                if (self.epoch_0_record) |epoch_0_record| {
                    if (acknowledgements.epoch == 0 and epoch_0_record.sequence_numbers.containsAny(acknowledgements.sequence_numbers)) {
                        log.debug("Server hello has been acknowledged", .{});
                        self.epoch_0_record = null;
                    }
                }
                if (self.epoch_2_record) |epoch_2_record| {
                    if (acknowledgements.epoch == 2 and epoch_2_record.sequence_numbers.containsAny(acknowledgements.sequence_numbers)) {
                        log.debug("Encrypted extensions, [...], finished have been acknowledged", .{});
                        self.epoch_2_record = null;
                    }
                }
            }

            var outgoing_writers: [2]?std.Io.Writer = .{ null, null };
            var outgoing_index: u1 = 0;

            // Retransmit server hello (if not yet acknowledged).
            if (self.epoch_0_record) |*epoch_0_record| {
                log.debug("Retransmitting server hello", .{});
                outgoing_writers[outgoing_index] = try epoch_0_record.retransmitEpoch0(
                    sequence_number_counter,
                    &outgoing_buffers[outgoing_index],
                );
                outgoing_index += 1;
            }

            // Retransmit encrypted extensions, [...], finished (if not yet acknowledged).
            if (self.epoch_2_record) |*epoch_2_record| {
                log.debug("Retransmitting encrypted extensions, [...], finished", .{});
                outgoing_writers[outgoing_index] = try epoch_2_record.retransmitEpoch2(
                    .server,
                    sequence_number_counter,
                    handshake_cipher,
                    &outgoing_buffers[outgoing_index],
                );
            }

            return outgoing_writers;
        }
    };

    crypto_material: handshake.CryptoMaterial,
    retransmitter: void = {},
    message_reassembler: ?handshake.MessageReassembler = null,
    retry_request_transcript: ?crypto.Transcript.Variant = null,

    fn respondFlight(
        context: *handshake.Context,
        crypto_material: handshake.CryptoMaterial,
        transcript: *crypto.Transcript.Variant,
        key_share: KeyShare,
        base_message_sequence_number: u1,
        outgoing_writers: *[2]std.Io.Writer,
    ) !struct { crypto.HandshakeCipher.Variant, Retransmitter } {
        const epoch_0_sequence_number = context.local_record_counter.counter.next() catch
            return error.RetryAttemptsExceeded;
        const epoch_2_sequence_number = context.local_record_counter.counter.next() catch
            return error.RetryAttemptsExceeded;

        // Respond with a server hello.
        var handshake_cipher: crypto.HandshakeCipher.Variant = handshake_cipher: {
            const Header = packed struct {
                handshake_header: handshake.MessageHeader,
                record_header: Record.LegacyHeader,

                const length = @divExact(@bitSizeOf(@This()), 8);
            };
            const header = outgoing_writers[0].writableArray(Header.length) catch unreachable;
            const server_hello_start = outgoing_writers[0].end;
            extension.Writer.writeEnum(&outgoing_writers[0], ProtocolVersion.dtls_1_2, .big) catch unreachable;
            outgoing_writers[0].writeAll(&crypto_material.local_random) catch unreachable;
            const KeyShareExtensionHeader = packed struct {
                group_1: KeyShareGroupHeader = .{},
                groups_length: u16 = KeyShareGroupHeader.header_length + KeyShareGroupHeader.payload_length,
                type: std.crypto.tls.ExtensionType = .key_share,

                const total_length = @divExact(@bitSizeOf(@This()), 8) + KeyShareGroupHeader.payload_length;

                const KeyShareGroupHeader = packed struct {
                    length: u16 = payload_length,
                    group: std.crypto.tls.NamedGroup = .x25519_ml_kem768,

                    const header_length = @divExact(@bitSizeOf(@This()), 8);
                    const payload_length =
                        std.crypto.kem.ml_kem.MLKem768.ciphertext_length + std.crypto.dh.X25519.public_length;
                };
            };
            outgoing_writers[0].writeStruct(
                @as(
                    packed struct {
                        extension_2_header: KeyShareExtensionHeader = .{},
                        extension_1: SupportedVersionsExtension = .{},
                        extensions_length: u16 = SupportedVersionsExtension.length + KeyShareExtensionHeader.total_length,
                        compression_method: std.crypto.tls.CompressionMethod = .null,
                        cipher_suite: std.crypto.tls.CipherSuite,
                        session_id_length: u8 = 0,
                    },
                    .{
                        .cipher_suite = switch (std.meta.activeTag(transcript.*)) {
                            inline else => |tag| @field(std.crypto.tls.CipherSuite, @tagName(tag)),
                        },
                    },
                ),
                .big,
            ) catch unreachable;
            const shared_secret = shared_secret: {
                const x25519_key_pair = std.crypto.dh.X25519.KeyPair.generateDeterministic(crypto_material.shared_secret_seeds.x25519);
                const x25519_shared_secret = std.crypto.dh.X25519.scalarmult(
                    x25519_key_pair.secret_key,
                    key_share.x25519_public_key,
                ) catch {
                    log.debug("Invalid X25519 shared secret", .{});
                    return error.InvalidSharedSecret;
                };
                const ml_kem768_encapsulated_secret =
                    key_share.ml_kem768_public_key.encapsDeterministic(&crypto_material.shared_secret_seeds.ml_kem768);
                outgoing_writers[0].writeAll(&ml_kem768_encapsulated_secret.ciphertext) catch unreachable;
                outgoing_writers[0].writeAll(&x25519_key_pair.public_key) catch unreachable;
                break :shared_secret ml_kem768_encapsulated_secret.shared_secret ++ x25519_shared_secret;
            };
            const server_hello: []const u8 = outgoing_writers[0].buffered()[server_hello_start..];
            extension.mem.writeStruct(
                Header,
                header,
                @as(Header, .{
                    .record_header = .{
                        .type = .handshake,
                        .epoch = 0,
                        .sequence_number = epoch_0_sequence_number.value,
                        .length = @intCast(handshake.MessageHeader.header_length + server_hello.len),
                    },
                    .handshake_header = .{
                        .type = .server_hello,
                        .length = @intCast(server_hello.len),
                        .sequence_number = @as(u16, base_message_sequence_number) + 0,
                        .fragment_length = @intCast(server_hello.len),
                    },
                }),
                .big,
            );

            // Update the transcript and derive the handshake cipher.
            switch (transcript.*) {
                inline else => |*transcript_, tag| {
                    const HandshakeCipher = @FieldType(crypto.HandshakeCipher.Variant, @tagName(tag));
                    transcript_.update(.server_hello, [_][]const u8{server_hello});
                    break :handshake_cipher @unionInit(
                        crypto.HandshakeCipher.Variant,
                        @tagName(tag),
                        HandshakeCipher.derive(transcript_.*, &shared_secret, &context.secrets_logger),
                    );
                },
            }
        };

        // Retain the full epoch 0 record for retransmission.
        const epoch_0_record = outgoing_writers[0].buffered();

        // Prepare the header for all following encrypted handshake messages.
        const unified_header = outgoing_writers[1].writableArray(Record.UnifiedHeader.encoded_length) catch unreachable;

        // Respond with encrypted extensions.
        {
            const EncryptedExtensions = packed struct {
                extension_1: UseSrtpExtension = .{},
                extensions_length: u16 = UseSrtpExtension.length,

                const length = @divExact(@bitSizeOf(@This()), 8);

                const UseSrtpExtension = packed struct {
                    mki_length: u8 = 0,
                    protection_profile_1: SrtpProtectionProfile = .SRTP_AEAD_AES_128_GCM,
                    protection_profiles_length: u16 = 2,
                    extension_length: u16 = 5,
                    type: std.crypto.tls.ExtensionType = .use_srtp,

                    const length = @divExact(@bitSizeOf(@This()), 8);
                };
            };
            outgoing_writers[1].writeStruct(
                handshake.MessageHeader{
                    .type = .encrypted_extensions,
                    .length = EncryptedExtensions.length,
                    .sequence_number = @as(u16, base_message_sequence_number) + 1,
                    .fragment_length = EncryptedExtensions.length,
                },
                .big,
            ) catch unreachable;
            const encrypted_extensions = outgoing_writers[1].writableArray(EncryptedExtensions.length) catch unreachable;
            extension.mem.writeStruct(
                EncryptedExtensions,
                encrypted_extensions,
                @as(EncryptedExtensions, .{}),
                .big,
            );
            switch (handshake_cipher) {
                inline else => |*cipher| cipher.transcript.update(
                    .encrypted_extensions,
                    [_][]const u8{encrypted_extensions},
                ),
            }
        }

        // Respond with certificate request.
        {
            const CertificateRequest = packed struct {
                extension_1: SignatureAlgorithmsExtension = .{},
                extensions_length: u16 = SignatureAlgorithmsExtension.length,
                context: u8 = 0x00, // No context needed.

                const length = @divExact(@bitSizeOf(@This()), 8);

                const SignatureAlgorithmsExtension = packed struct {
                    signature_algorithm_1: std.crypto.tls.SignatureScheme = .ecdsa_secp256r1_sha256,
                    signature_algorithms_length: u16 = 2,
                    extension_length: u16 = 4,
                    type: std.crypto.tls.ExtensionType = .signature_algorithms,

                    const length = @divExact(@bitSizeOf(@This()), 8);
                };
            };
            outgoing_writers[1].writeStruct(
                handshake.MessageHeader{
                    .type = .certificate_request,
                    .length = CertificateRequest.length,
                    .sequence_number = @as(u16, base_message_sequence_number) + 2,
                    .fragment_length = CertificateRequest.length,
                },
                .big,
            ) catch unreachable;
            const certificate_request = outgoing_writers[1].writableArray(CertificateRequest.length) catch unreachable;
            extension.mem.writeStruct(
                CertificateRequest,
                certificate_request,
                @as(CertificateRequest, .{}),
                .big,
            );
            switch (handshake_cipher) {
                inline else => |*cipher| cipher.transcript.update(
                    .certificate_request,
                    [_][]const u8{certificate_request},
                ),
            }
        }
        const signing_key = std.crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair.generateDeterministic(
            crypto_material.p256_signing_key_seed,
        ) catch {
            log.debug("Invalid P256 signing key", .{});
            return error.InvalidSigningKey;
        };

        // Respond with certificate.
        {
            const handshake_header =
                outgoing_writers[1].writableArray(handshake.MessageHeader.header_length) catch unreachable;
            const CertificateEntry = struct {
                const Header = packed struct {
                    certificate_length: u24,

                    const length = @divExact(@bitSizeOf(@This()), 8);
                };

                const Footer = packed struct {
                    extensions_length: u16 = 0,

                    const length = @divExact(@bitSizeOf(@This()), 8);
                };

                const overhead_length = Header.length + Footer.length;
            };
            const CertificatesHeader = packed struct {
                certificate_1: CertificateEntry.Header,
                certificates_length: u24,
                context: u8 = 0x00, // No context needed.

                const length = @divExact(@bitSizeOf(@This()), 8);
            };
            const certificates_header = outgoing_writers[1].writableArray(CertificatesHeader.length) catch unreachable;
            const certificate = certificate: {
                var signer = signing_key.signer(crypto_material.p256_signature_noise) catch unreachable;
                const certificate_start = outgoing_writers[1].end;
                x509.encodeSelfSigned(&outgoing_writers[1], crypto_material.started_at, signing_key, &signer) catch {
                    log.debug("Unable to create certificate", .{});
                    return error.CertificateFailed;
                };
                break :certificate outgoing_writers[1].buffered()[certificate_start..];
            };
            const certificate_footer = outgoing_writers[1].writableArray(CertificateEntry.Footer.length) catch unreachable;
            extension.mem.writeStruct(
                CertificatesHeader,
                certificates_header,
                @as(CertificatesHeader, .{
                    .certificates_length = @intCast(CertificateEntry.overhead_length + certificate.len),
                    .certificate_1 = .{
                        .certificate_length = @intCast(certificate.len),
                    },
                }),
                .big,
            );
            extension.mem.writeStruct(
                CertificateEntry.Footer,
                certificate_footer,
                @as(CertificateEntry.Footer, .{}),
                .big,
            );
            switch (handshake_cipher) {
                inline else => |*cipher| cipher.transcript.update(
                    .certificate,
                    [_][]const u8{ certificates_header, certificate, certificate_footer },
                ),
            }
            const length = CertificatesHeader.length + certificate.len + CertificateEntry.Footer.length;
            extension.mem.writeStruct(
                handshake.MessageHeader,
                handshake_header,
                @as(handshake.MessageHeader, .{
                    .type = .certificate,
                    .length = @intCast(length),
                    .sequence_number = @as(u16, base_message_sequence_number) + 3,
                    .fragment_length = @intCast(length),
                }),
                .big,
            );
        }

        // Respond with certificate verify.
        {
            const handshake_header =
                outgoing_writers[1].writableArray(handshake.MessageHeader.header_length) catch unreachable;
            const certificate_verify_header =
                outgoing_writers[1].writableArray(handshake.fragments.CertificateVerifyHeader.length) catch unreachable;
            var der_signature_buffer: [std.crypto.sign.ecdsa.EcdsaP256Sha256.Signature.der_encoded_length_max]u8 = undefined;
            const der_signature = certificate_verify: {
                var signer = signing_key.signer(crypto_material.p256_signature_noise) catch unreachable;
                crypto.HandshakeCipher.CertificateVerifyData.prelude(.server, handshake_cipher, &signer);
                const der_signature = (signer.finalize() catch {
                    log.debug("Unable to create certificate verify", .{});
                    return error.CertificateVerifyFailed;
                }).toDer(&der_signature_buffer);
                break :certificate_verify der_signature;
            };
            outgoing_writers[1].writeAll(der_signature) catch unreachable;
            extension.mem.writeStruct(
                handshake.fragments.CertificateVerifyHeader,
                certificate_verify_header,
                @as(handshake.fragments.CertificateVerifyHeader, .{
                    .signature_length = @intCast(der_signature.len),
                }),
                .big,
            );
            switch (handshake_cipher) {
                inline else => |*cipher| cipher.transcript.update(
                    .certificate_verify,
                    [_][]const u8{ certificate_verify_header, der_signature },
                ),
            }
            extension.mem.writeStruct(
                handshake.MessageHeader,
                handshake_header,
                @as(handshake.MessageHeader, .{
                    .type = .certificate_verify,
                    .length = @intCast(handshake.fragments.CertificateVerifyHeader.length + der_signature.len),
                    .sequence_number = @as(u16, base_message_sequence_number) + 4,
                    .fragment_length = @intCast(handshake.fragments.CertificateVerifyHeader.length + der_signature.len),
                }),
                .big,
            );
        }

        // Respond with finished.
        {
            const handshake_header =
                outgoing_writers[1].writableArray(handshake.MessageHeader.header_length) catch unreachable;
            const verify_data_length = switch (handshake_cipher) {
                inline else => |*cipher| verify_data: {
                    const verify_data = cipher.finished_key.verifyData(.server, cipher.transcript);
                    outgoing_writers[1].writeAll(&verify_data) catch unreachable;
                    cipher.transcript.update(.finished, [_][]const u8{&verify_data});
                    break :verify_data verify_data.len;
                },
            };
            extension.mem.writeStruct(
                handshake.MessageHeader,
                handshake_header,
                @as(handshake.MessageHeader, .{
                    .type = .finished,
                    .length = @intCast(verify_data_length),
                    .sequence_number = @as(u16, base_message_sequence_number) + 5,
                    .fragment_length = @intCast(verify_data_length),
                }),
                .big,
            );
        }

        // Add the content type.
        extension.Writer.writeEnum(
            &outgoing_writers[1],
            ContentType.handshake,
            .big,
        ) catch unreachable;

        // Retain the epoch 2 record with the blank unified header and the plaintext payload for retransmission.
        const epoch_2_record = try retransmission.BufferedRecord
            .from(epoch_2_sequence_number, outgoing_writers[1].buffered());

        {
            // Write the unified header.
            Record.UnifiedHeader.encode(unified_header, 2, epoch_2_sequence_number);

            // Encrypt handshake messages.
            switch (handshake_cipher) {
                inline else => |*cipher| cipher.cipher.server
                    .encrypt(epoch_2_sequence_number, unified_header, &outgoing_writers[1]) catch unreachable,
            }
        }

        // Create the retransmitter.
        const retransmitter: Retransmitter = .{
            .epoch_0_record = try retransmission.BufferedRecord
                .from(epoch_0_sequence_number, epoch_0_record),
            .epoch_2_record = epoch_2_record,
        };
        return .{ handshake_cipher, retransmitter };
    }

    fn respondHelloRetryRequest(
        sequence_number_counter: *RecordSequenceNumber.Local.Counter,
        transcript: *crypto.Transcript.Variant,
        outgoing_writer: *std.Io.Writer,
    ) void {
        // Respond with a hello retry request.
        const KeyShareExtension = packed struct {
            group: std.crypto.tls.NamedGroup = .x25519_ml_kem768,
            group_length: u16 = 2,
            type: std.crypto.tls.ExtensionType = .key_share,

            const length = @divExact(@bitSizeOf(@This()), 8);
        };
        const HelloRetryRequest = packed struct {
            extension_2: KeyShareExtension = .{},
            extension_1: SupportedVersionsExtension = .{},
            extensions_length: u16 = SupportedVersionsExtension.length + KeyShareExtension.length,
            compression_method: std.crypto.tls.CompressionMethod = .null,
            cipher_suite: std.crypto.tls.CipherSuite,
            session_id_length: u8 = 0,
            magic_random: u256 = 0xcf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c,
            version: ProtocolVersion = .dtls_1_2,

            const length = @divExact(@bitSizeOf(@This()), 8);
        };
        const sequence_number = sequence_number_counter.counter.next() catch unreachable;
        outgoing_writer.writeStruct(
            @as(packed struct {
                handshake_header: handshake.MessageHeader,
                record_header: Record.LegacyHeader,
            }, .{
                .record_header = .{
                    .type = .handshake,
                    .epoch = 0,
                    .sequence_number = sequence_number.value,
                    .length = handshake.MessageHeader.header_length + HelloRetryRequest.length,
                },
                .handshake_header = .{
                    .type = .server_hello,
                    .length = HelloRetryRequest.length,
                    .sequence_number = 0,
                    .fragment_length = HelloRetryRequest.length,
                },
            }),
            .big,
        ) catch unreachable;
        const hello_retry_request = outgoing_writer.writableArray(HelloRetryRequest.length) catch unreachable;
        extension.mem.writeStruct(
            HelloRetryRequest,
            hello_retry_request,
            @as(HelloRetryRequest, .{
                .cipher_suite = switch (std.meta.activeTag(transcript.*)) {
                    inline else => |tag| @field(std.crypto.tls.CipherSuite, @tagName(tag)),
                },
            }),
            .big,
        );
        switch (transcript.*) {
            inline else => |*transcript_| transcript_.update(.server_hello, [_][]const u8{hello_retry_request}),
        }
    }

    fn handleClientHello(
        secrets_logger: *?crypto.SecretsLogger,
        incoming_message_reader: *std.Io.Reader,
    ) !struct { crypto.Transcript.Variant, Parameters, ?KeyShare } {
        // Validate version.
        {
            const version = incoming_message_reader.takeEnumNonexhaustive(ProtocolVersion, .big) catch
                return error.InvalidClientHello;
            if (version != .dtls_1_2) {
                log.debug("Unexpected legacy version {x}", .{version});
                return error.UnexpectedLegacyVersion;
            }
        }

        // Take remote random.
        const remote_random =
            incoming_message_reader.takeArray(handshake.random_length) catch return error.InvalidClientHello;
        if (secrets_logger.*) |*logger| {
            logger.client_random = remote_random.*;
        }

        // Determine the cipher suite.
        const transcript: crypto.Transcript.Variant = transcript: {
            const fragment = incoming_message_reader.takeStruct(
                packed struct {
                    cipher_suites_length: u16,
                    cookie_length: u8,
                    session_id_length: u8,
                },
                .big,
            ) catch return error.InvalidClientHello;

            // Ensure there's no session ID or cookie present.
            if (fragment.session_id_length != 0x00) {
                log.debug("Unexpected session ID presence", .{});
                return error.UnexpectedSessionIdPresence;
            }
            if (fragment.cookie_length != 0x00) {
                log.debug("Unexpected cookie presence", .{});
                return error.UnexpectedCookiePresence;
            }

            // Seek through the cipher suites and determine our best match.
            var best_cipher_suite_by_priority: ?usize = null;
            const cipher_suite_tags = comptime std.meta.tags(std.meta.Tag(crypto.Transcript.Variant));
            var cipher_suites_reader = std.Io.Reader.fixed(
                incoming_message_reader.take(fragment.cipher_suites_length) catch return error.InvalidClientHello,
            );
            while (cipher_suites_reader.bufferedLen() > 0) {
                const offered = cipher_suites_reader.takeEnumNonexhaustive(
                    std.crypto.tls.CipherSuite,
                    .big,
                ) catch return error.InvalidClientHello;
                inline for (cipher_suite_tags, 0..) |suite, priority| {
                    const available = @field(std.crypto.tls.CipherSuite, @tagName(suite));
                    if (offered == available and
                        (best_cipher_suite_by_priority == null or best_cipher_suite_by_priority.? > priority))
                    {
                        best_cipher_suite_by_priority = priority;
                    }
                }
            }
            const selected_cipher_suite_by_priority = best_cipher_suite_by_priority orelse {
                log.debug("Unsupported cipher suites", .{});
                return error.UnsupportedCipherSuites;
            };
            inline for (cipher_suite_tags, 0..) |suite, priority| {
                if (selected_cipher_suite_by_priority == priority) {
                    const Transcript = @FieldType(crypto.Transcript.Variant, @tagName(suite));
                    break :transcript @unionInit(crypto.Transcript.Variant, @tagName(suite), Transcript.init());
                }
            }
            unreachable;
        };

        var extensions_reader = extensions_reader: {
            const fragment = incoming_message_reader.takeStruct(
                packed struct {
                    extensions_length: u16,
                    compression_method: std.crypto.tls.CompressionMethod,
                    compression_methods_length: u8,
                },
                .big,
            ) catch return error.InvalidClientHello;

            // Ensure there are no compression methods present.
            if (fragment.compression_methods_length != 1 or fragment.compression_method != .null) {
                log.debug("Unexpected compression method present", .{});
                return error.UnexpectedCompressionMethodPresent;
            }

            // Prepare extensions reader (and ensure nothing follows the extensions).
            const extensions_reader = std.Io.Reader.fixed(
                incoming_message_reader.take(fragment.extensions_length) catch return error.InvalidClientHello,
            );
            if (incoming_message_reader.bufferedLen() > 0) {
                log.debug("Unexpected bytes after end of handshake message", .{});
                return error.UnexpectedRemainingMessageData;
            }
            break :extensions_reader extensions_reader;
        };

        // Seek through extensions and establish the connection parameters and key share.
        var parameters: Parameters = .{};
        var key_share: ?KeyShare = null;
        while (extensions_reader.bufferedLen() > 0) {
            // Decode the extension.
            const extension_header = extensions_reader.takeStruct(packed struct {
                length: u16,
                type: std.crypto.tls.ExtensionType,
            }, .big) catch return error.InvalidClientHello;
            var extension_reader = std.Io.Reader.fixed(
                extensions_reader.take(extension_header.length) catch return error.InvalidClientHello,
            );

            // Handle the extension.
            //
            // Note: We generally look for what we need and ignore what comes afterwards in
            // the extension, even if it's completely bogus.
            switch (extension_header.type) {
                .supported_versions => {
                    // Ensure DTLS 1.3 is supported.
                    extension_reader.discardAll(1) catch {};
                    while (true) {
                        const version = extension_reader.takeEnumNonexhaustive(ProtocolVersion, .big) catch {
                            log.debug("Missing support for version 1.3 ({x})", .{ProtocolVersion.dtls_1_3});
                            return error.UnsupportedVersion;
                        };
                        if (version == .dtls_1_3) {
                            parameters.supports_dtls_1_3 = true;
                            break;
                        }
                    }
                },

                .signature_algorithms => {
                    // Ensure we have common support for a signature algorithm.
                    extension_reader.discardAll(2) catch {};
                    while (true) {
                        const scheme = extension_reader.takeEnumNonexhaustive(std.crypto.tls.SignatureScheme, .big) catch {
                            log.debug("Missing support for required signature schemes", .{});
                            return error.UnsupportedSignatureSchemes;
                        };
                        if (scheme == .ecdsa_secp256r1_sha256) {
                            parameters.supports_ecdsa_secp256r1_sha256_signature = true;
                            break;
                        }
                    }
                },

                .supported_groups => {
                    // Ensure we have common support for a group.
                    extension_reader.discardAll(2) catch {};
                    while (true) {
                        const group = extension_reader.takeEnumNonexhaustive(std.crypto.tls.NamedGroup, .big) catch {
                            log.debug("Missing support for required group", .{});
                            return error.UnsupportedGroup;
                        };
                        if (group == .x25519_ml_kem768) {
                            parameters.supports_x25519_ml_kem_768_group = true;
                            break;
                        }
                    }
                },

                .key_share => {
                    // Seek through key shares until we find the group we want.
                    extension_reader.discardAll(2) catch {};
                    while (extension_reader.bufferedLen() > 0) {
                        const group_header = extension_reader.takeStruct(packed struct {
                            length: u16,
                            group: std.crypto.tls.NamedGroup,
                        }, .big) catch return error.InvalidClientHello;
                        if (group_header.group == .x25519_ml_kem768) {
                            if (group_header.length != std.crypto.kem.ml_kem.MLKem768.PublicKey.encoded_length + std.crypto.dh.X25519.public_length) {
                                log.debug("Invalid key share length", .{});
                                return error.InvalidKeyShareExtension;
                            }
                            key_share = .{
                                .ml_kem768_public_key = std.crypto.kem.ml_kem.MLKem768.PublicKey.fromBytes(
                                    extension_reader.takeArray(
                                        std.crypto.kem.ml_kem.MLKem768.PublicKey.encoded_length,
                                    ) catch return error.InvalidKeyShareExtension,
                                ) catch return error.InvalidMlKem768PublicKey,
                                .x25519_public_key = (extension_reader.takeArray(
                                    std.crypto.dh.X25519.public_length,
                                ) catch return error.InvalidKeyShareExtension).*,
                            };
                            break;
                        } else {
                            _ = extension_reader.discardAll(group_header.length) catch
                                return error.InvalidKeyShareExtension;
                        }
                    }
                },

                .use_srtp => {
                    // Seek through the SRTP protection profiles until we find the one we want.
                    //
                    // Note: We're ignoring MKIs. I have no idea wtf they are anyways. The RFC isn't helpful.
                    const length = extension_reader.takeInt(u16, .big) catch {
                        log.debug("Missing required key share", .{});
                        return error.InvalidUseSrtpExtension;
                    };
                    extension_reader = std.Io.Reader.fixed(
                        extension_reader.take(length) catch return error.InvalidUseSrtpExtension,
                    );
                    while (true) {
                        const protection_profile = extension_reader.takeEnumNonexhaustive(SrtpProtectionProfile, .big) catch
                            return error.UnsupportedSrtpProtectionProfiles;
                        if (protection_profile == .SRTP_AEAD_AES_128_GCM) {
                            parameters.supports_srtp_aead_aes_128_gcm = true;
                            break;
                        }
                    }
                },

                else => {},
            }
        }
        return .{ transcript, parameters, key_share };
    }

    fn processRecord(
        _: @This(),
        _: handshake.Context,
        incoming_record: *Record,
    ) !handshake.ProcessedRecord {
        switch (incoming_record.*) {
            // We accept an unencrypted handshake payload, acknowledgements or an alert.
            .legacy => |legacy_record| {
                switch (legacy_record.header.type) {
                    .handshake => return handshake.ProcessedRecord.payloadFromLegacy(.handshake, legacy_record),
                    .ack => return handshake.ProcessedRecord.payloadFromLegacy(.acknowledgements, legacy_record),
                    .alert => return handshake.ProcessedRecord.alertPayloadFromLegacy(legacy_record),
                    else => try Record.unexpectedContentType(log, legacy_record.header.type),
                }
            },

            // We do not accept any encrypted records.
            .unified => {
                log.debug("Unexpected unified header", .{});
                return error.UnexpectedUnifiedHeader;
            },
        }
    }

    fn handleMessage(
        self: @This(),
        context: *handshake.Context,
        incoming_message: []const u8,
        outgoing_buffers: *[2][packet.OutgoingPacket.capacity]u8,
    ) !struct {
        union(enum) {
            server_expect_client_hello: ServerExpectClientHello,
            server_expect_certificate: ServerExpectCertificate,
        },
        [2]?std.Io.Writer,
    } {
        var incoming_message_reader = std.Io.Reader.fixed(incoming_message);

        // Handle client hello.
        var transcript, const parameters, const maybe_key_share = try handleClientHello(
            &context.secrets_logger,
            &incoming_message_reader,
        );
        log.debug("Processed client hello", .{});

        // Ensure the parameters are established in principle.
        if (!parameters.supported()) {
            log.debug("Unsupported parameters", .{});
            return error.UnsupportedParameters;
        }

        // Ensure the desired key share is available or respond with a hello retry request.
        var outgoing_writers: [2]std.Io.Writer = .{
            std.Io.Writer.fixed(&outgoing_buffers[0]),
            std.Io.Writer.fixed(&outgoing_buffers[1]),
        };
        const key_share = maybe_key_share orelse {
            if (context.remote_message_counter.counter.value.value != 0) {
                log.debug("Missing desired key share, already responded with hello retry request", .{});
                return error.UnsupportedKeyShare;
            }
            log.debug("Missing desired key share, responding with hello retry request", .{});
            switch (transcript) {
                inline else => |*transcript_| {
                    const Transcript = @TypeOf(transcript_.*);
                    var client_hello_transcript = Transcript.init();
                    client_hello_transcript.update(expected_type, [_][]const u8{incoming_message});
                    transcript_.update(.message_hash, [_][]const u8{&client_hello_transcript.hash.finalResult()});
                },
            }
            respondHelloRetryRequest(
                &context.local_record_counter,
                &transcript,
                &outgoing_writers[0],
            );
            return .{
                .{ .server_expect_client_hello = .{
                    .crypto_material = self.crypto_material,
                    .retry_request_transcript = transcript,
                } },
                .{ outgoing_writers[0], null },
            };
        };

        // If we sent a hello retry request, use that transcript.
        //
        // Note: Our implementation is very lenient here as it doesn't actually care if the client decided
        // to radically alter their client hello from the original one. We only check if the transcript's
        // tag matches (i.e. the cipher suite matches the originally selected one). This should have no
        // security implications. The client can intentionally shoot themselves in the foot but that's all.
        if (self.retry_request_transcript) |retry_request_transcript| {
            if (std.meta.activeTag(transcript) != std.meta.activeTag(retry_request_transcript)) {
                log.debug("Mismatching cipher suite after a hello retry request", .{});
                return error.CipherSuiteMismatch;
            }
            transcript = retry_request_transcript;
        }

        // Update the transcript.
        switch (transcript) {
            inline else => |*transcript_| transcript_.update(expected_type, [_][]const u8{incoming_message}),
        }

        // Respond with server hello, [...], finished messages.
        log.debug("Responding with server hello, [...], finished", .{});
        const handshake_cipher, const retransmitter = try respondFlight(
            context,
            self.crypto_material,
            &transcript,
            key_share,
            @intCast(context.remote_message_counter.counter.value.value), // odd looking but not wrong!
            &outgoing_writers,
        );

        // Derive application cipher.
        //
        // Note: We need to do this here since the transcript would be updated by subsequent client messages.
        const application_cipher = switch (handshake_cipher) {
            inline else => |cipher, tag| application_cipher: {
                const ApplicationCipher = @FieldType(crypto.ApplicationCipher.Variant, @tagName(tag));
                break :application_cipher @unionInit(
                    crypto.ApplicationCipher.Variant,
                    @tagName(tag),
                    ApplicationCipher.derive(cipher.transcript, cipher.main_secret, &context.secrets_logger),
                );
            },
        };

        // Move to subsequent state.
        return .{
            .{ .server_expect_certificate = .{
                .handshake_cipher = handshake_cipher,
                .application_cipher = application_cipher,
                .retransmitter = retransmitter,
            } },
            .{ outgoing_writers[0], outgoing_writers[1] },
        };
    }
};

// We have sent server hello, [...], finished (flight 1) and now expect client certificate,
// [...], finished (tracked as a sub-state).
const ServerExpectCertificate = struct {
    const log = std.log.scoped(.dtls_server_cc);

    const expected_epoch = 2;
    const expected_type = std.crypto.tls.HandshakeType.certificate;

    handshake_cipher: crypto.HandshakeCipher.Variant,
    application_cipher: crypto.ApplicationCipher.Variant,
    retransmitter: ServerExpectClientHello.Retransmitter,
    message_reassembler: ?handshake.MessageReassembler = null,

    fn processRecord(
        self: @This(),
        context: handshake.Context,
        incoming_record: *Record,
    ) !handshake.ProcessedRecord {
        switch (incoming_record.*) {
            // We accept encrypted records of epoch 2. We only accept alerts and handshake payloads.
            .unified => |*unified_record| return state_common
                .acceptEpoch2Payload(log, .client, context, self.handshake_cipher, unified_record),

            // We accept unencrypted acknowledgements and alert since encryption has not been fully established yet.
            .legacy => |legacy_record| {
                switch (legacy_record.header.type) {
                    .ack => return handshake.ProcessedRecord.payloadFromLegacy(.acknowledgements, legacy_record),
                    .alert => return handshake.ProcessedRecord.alertPayloadFromLegacy(legacy_record),
                    else => try Record.unexpectedContentType(log, legacy_record.header.type),
                }
            },
        }
    }

    fn handleCertificate(
        expected_certificate_hash: [std.crypto.hash.sha2.Sha256.digest_length]u8,
        incoming_message: []const u8,
    ) !x509.PublicKey {
        var incoming_message_reader = std.Io.Reader.fixed(incoming_message);

        // Expect no context to be provided.
        {
            const context_length = incoming_message_reader.takeByte() catch return error.InvalidCertificateMessage;
            if (context_length != 0) {
                log.debug("Unexpected certificate context (length={d})", .{context_length});
                return error.UnexpectedCertificateContext;
            }
        }

        const public_key = public_key: {
            // This is a list but we only look at the first certificate, which should be the one we're interested in.
            incoming_message_reader.discardAll(3) catch return error.InvalidCertificateMessage;
            const certificate = certificate: {
                // Extract the der-encoded X.509 certificate.
                const length = incoming_message_reader.takeInt(u24, .big) catch return error.InvalidCertificateMessage;
                const certificate = incoming_message_reader.take(length) catch return error.InvalidCertificateMessage;

                // Expect no extensions to be present.
                const extensions_length = incoming_message_reader.takeInt(u16, .big) catch return error.InvalidCertificateMessage;
                if (extensions_length != 0) {
                    log.debug("Unexpected certificate extensions (length={d})", .{extensions_length});
                    return error.UnexpectedCertificateExtensions;
                }

                break :certificate certificate;
            };

            // Ensure the certificate matches the provided fingerprint.
            {
                log.warn("TODO: DO CERTIFICATE HASH COMPARISON", .{});
                _ = &expected_certificate_hash;
                // var certificate_hash: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
                // std.crypto.hash.sha2.Sha256.hash(certificate, &certificate_hash, .{});
                // if (!std.mem.eql(u8, &certificate_hash, &expected_certificate_hash)) {
                //     return error.CertificateMismatch;
                // }
            }

            // Decode the public key from the certificate.
            //
            // SECURITY: We do not validate the signature because it's self signed and therefore irrelevant
            // in this context. Checking the signature in the subsequent certificate verify message will ensure
            // that the client has the respective private key. That's sufficient.
            var certificate_reader = std.Io.Reader.fixed(certificate);
            const public_key = x509.PublicKey.decodeFromCertificate(&certificate_reader) catch |err| {
                log.debug("Invalid certificate (cause={s})", .{@errorName(err)});
                return error.InvalidCertificate;
            };

            break :public_key public_key;
        };

        // Note: There may be remaining bytes since we haven't read all certificates. Intentionally not checking for that.
        return public_key;
    }

    fn handleMessage(self: *@This(), incoming_message: []const u8) !ServerExpectCertificateVerify {
        // Handle certificate and retrieve the public key.
        const public_key = try handleCertificate(@splat(0x00), incoming_message);
        log.debug("Processed certificate", .{});

        // Update the transcript.
        switch (self.handshake_cipher) {
            inline else => |*cipher| cipher.transcript.update(expected_type, [_][]const u8{incoming_message}),
        }

        // Move to subsequent state.
        return .{
            .handshake_cipher = self.handshake_cipher,
            .application_cipher = self.application_cipher,
            .public_key = public_key,
        };
    }

    inline fn triggerRetransmission(
        self: *@This(),
        context: *handshake.Context,
        maybe_acknowledgements: ?handshake.RecordAcknowledgements,
        outgoing_buffers: *[2][packet.OutgoingPacket.capacity]u8,
    ) ![2]?std.Io.Writer {
        return self.retransmitter.retransmit(
            &context.local_record_counter,
            self.handshake_cipher,
            maybe_acknowledgements,
            outgoing_buffers,
        );
    }
};

// We have confirmation that our previous flight was received and now expect a client certificate
// verify.
const ServerExpectCertificateVerify = struct {
    const log = std.log.scoped(.dtls_server_ccv);

    const expected_epoch = 2;
    const expected_type = std.crypto.tls.HandshakeType.certificate_verify;

    handshake_cipher: crypto.HandshakeCipher.Variant,
    application_cipher: crypto.ApplicationCipher.Variant,
    public_key: x509.PublicKey,
    retransmitter: void = {},
    message_reassembler: ?handshake.MessageReassembler = null,

    fn processRecord(
        self: @This(),
        context: handshake.Context,
        incoming_record: *Record,
    ) !handshake.ProcessedRecord {
        switch (incoming_record.*) {
            // We accept encrypted records of epoch 2. We only accept alerts and handshake payloads.
            .unified => |*unified_record| return state_common
                .acceptEpoch2Payload(log, .client, context, self.handshake_cipher, unified_record),

            // We have confirmation that our previous flight was received, so we do no longer accept legacy records.
            .legacy => {
                log.debug("Unexpected legacy header", .{});
                return error.UnexpectedLegacyHeader;
            },
        }
    }

    fn handleCertificateVerify(
        handshake_cipher: crypto.HandshakeCipher.Variant,
        public_key: x509.PublicKey,
        incoming_message: []const u8,
    ) !void {
        var incoming_message_reader = std.Io.Reader.fixed(incoming_message);

        // Ensure the expected signature algorithm has been used.
        const certificate_verify = incoming_message_reader.takeStruct(
            handshake.fragments.CertificateVerifyHeader,
            .big,
        ) catch return error.InvalidCertificateVerify;
        if (certificate_verify.signature_algorithm != .ecdsa_secp256r1_sha256) {
            log.debug("Unexpected signature algorithm (expected {s}, actual {s})", .{
                std.enums.tagName(std.crypto.tls.SignatureScheme, certificate_verify.signature_algorithm) orelse "?",
                @tagName(std.crypto.tls.SignatureScheme.ecdsa_secp256r1_sha256),
            });
            return error.UnexpectedSignatureAlgorithm;
        }

        // Decode and verify the signature.
        {
            const der_signature = incoming_message_reader.take(certificate_verify.signature_length) catch
                return error.InvalidCertificateVerify;
            const signature = std.crypto.sign.ecdsa.EcdsaP256Sha256.Signature.fromDer(der_signature) catch
                return error.InvalidSignatureEncoding;
            var verifier = signature.verifier(switch (public_key) {
                .secp256r1 => |key| key,
            }) catch |err| {
                log.debug("Unable to create signature verifier (cause: {s})", .{@errorName(err)});
                return error.InvalidSignature;
            };
            crypto.HandshakeCipher.CertificateVerifyData.prelude(.client, handshake_cipher, &verifier);
            verifier.verify() catch |err| {
                log.debug("Invalid signature (cause: {s})", .{@errorName(err)});
                return error.InvalidSignature;
            };
        }

        // Ensure there are no remaining bytes.
        if (incoming_message_reader.bufferedLen() > 0) {
            log.debug("Unexpected bytes after end of handshake message", .{});
            return error.UnexpectedRemainingMessageData;
        }
    }

    fn handleMessage(self: *@This(), incoming_message: []const u8) !ServerExpectFinished {
        // Handle certificate verify.
        try handleCertificateVerify(self.handshake_cipher, self.public_key, incoming_message);
        log.debug("Processed certificate verify", .{});

        // Update the transcript.
        switch (self.handshake_cipher) {
            inline else => |*cipher| cipher.transcript.update(expected_type, [_][]const u8{incoming_message}),
        }

        // Move to subsequent state.
        return .{
            .handshake_cipher = self.handshake_cipher,
            .application_cipher = self.application_cipher,
        };
    }
};

// We have confirmation that our previous flight was received and now expect a client finished.
const ServerExpectFinished = struct {
    const log = std.log.scoped(.dtls_server_fin);

    const expected_epoch = 2;
    const expected_type = std.crypto.tls.HandshakeType.finished;

    handshake_cipher: crypto.HandshakeCipher.Variant,
    application_cipher: crypto.ApplicationCipher.Variant,
    retransmitter: void = {},
    message_reassembler: ?handshake.MessageReassembler = null,

    fn processRecord(
        self: @This(),
        context: handshake.Context,
        incoming_record: *Record,
    ) !handshake.ProcessedRecord {
        switch (incoming_record.*) {
            // We accept encrypted records of epoch 2. We only accept alerts and handshake payloads.
            .unified => |*unified_record| return state_common
                .acceptEpoch2Payload(log, .client, context, self.handshake_cipher, unified_record),

            // We have confirmation that our previous flight was received, so we do no longer accept legacy records.
            .legacy => {
                log.debug("Unexpected legacy header", .{});
                return error.UnexpectedLegacyHeader;
            },
        }
    }

    fn handleFinished(
        handshake_cipher: crypto.HandshakeCipher.Variant,
        verify_data: []const u8,
    ) !void {
        const matches = switch (handshake_cipher) {
            inline else => |cipher| std.mem.eql(u8, verify_data, &cipher.finished_key.verifyData(.client, cipher.transcript)),
        };
        if (!matches) {
            log.debug("Verify data mismatch", .{});
            return error.InvalidVerifyData;
        }
    }

    fn handleMessage(self: *@This(), incoming_message: []const u8) !void {
        // Handle finished.
        try handleFinished(self.handshake_cipher, incoming_message);
        log.debug("Processed finished", .{});
    }
};

const alert = struct {
    const Alert = packed struct {
        description: std.crypto.tls.Alert.Description,
        level: std.crypto.tls.Alert.Level,
    };

    fn handlePayload(log: anytype, incoming_payload: []const u8) !void {
        // Decode alert.
        var incoming_payload_reader = std.Io.Reader.fixed(incoming_payload);
        const alert_ = incoming_payload_reader.takeStruct(Alert, .big) catch {
            log.debug("Invalid alert", .{});
            return error.InvalidAlert;
        };
        log.info("Discarding alert (level={s}, description={s})", .{
            std.enums.tagName(std.crypto.tls.Alert.Level, alert_.level) orelse "?",
            std.enums.tagName(std.crypto.tls.Alert.Description, alert_.description) orelse "?",
        });
    }
};

pub const PacketProcessingState = union(enum) {
    pending_record,
    pending_handshake_payload: handshake.Payload,
    done,

    inline fn nextRecord(record_reader: std.Io.Reader) PacketProcessingState {
        return if (record_reader.bufferedLen() > 0) .pending_record else .done;
    }

    inline fn nextHandshakePayload(
        record_reader: std.Io.Reader,
        handshake_payload: handshake.Payload,
    ) PacketProcessingState {
        return if (handshake_payload.reader.bufferedLen() > 0)
            .{ .pending_handshake_payload = handshake_payload }
        else
            nextRecord(record_reader);
    }
};

const HandleDataResult = struct {
    processing_state: PacketProcessingState,
    timer: Timer = .unchanged,
    outgoing_writers: [2]?std.Io.Writer = .{ null, null },

    const next_packet: @This() = .{ .processing_state = .done };

    inline fn nextRecord(record_reader: std.Io.Reader) @This() {
        return .{ .processing_state = PacketProcessingState.nextRecord(record_reader) };
    }

    inline fn nextHandshakeFragment(record_reader: std.Io.Reader, handshake_payload: handshake.Payload) @This() {
        return .{ .processing_state = PacketProcessingState
            .nextHandshakePayload(record_reader, handshake_payload) };
    }
};

const HandshakePhase = struct {
    const State = union(enum) {
        server_expect_client_hello: ServerExpectClientHello,
        server_expect_certificate: ServerExpectCertificate,
        server_expect_certificate_verify: ServerExpectCertificateVerify,
        server_expect_finished: ServerExpectFinished,
    };

    context: handshake.Context = .{},
    state: State,

    fn handleData(
        self: *@This(),
        incoming_reader: *std.Io.Reader,
        incoming_packet_state: *PacketProcessingState,
        outgoing_buffers: *[2][packet.OutgoingPacket.capacity]u8,
    ) !struct { HandleDataResult, ?crypto.ApplicationCipher.Variant } {
        const incoming_handshake_payload, const incoming_message = incoming_message: switch (self.state) {
            inline else => |*state| {
                const CurrentState = @TypeOf(state.*);
                const log = CurrentState.log;

                // Decode the record into a handshake payload (i.e. one or more handshake messages), or
                // continue handling remaining handshake payloads.
                var incoming_handshake_payload = handshake_payload: switch (incoming_packet_state.*) {
                    .pending_record => {
                        var incoming_record = Record.decode(log, incoming_reader) catch |err| {
                            log.debug("Discarding packet (cause={s})", .{@errorName(err)});
                            return .{ HandleDataResult.next_packet, null };
                        };
                        var processed_record = state.processRecord(self.context, &incoming_record) catch |err| {
                            log.debug("Discarding record (cause={s})", .{@errorName(err)});
                            return .{ HandleDataResult.nextRecord(incoming_reader.*), null };
                        };

                        // Advance the remote sequence number.
                        _ = self.context.remote_record_counter.counter.advanceTo(processed_record.sequence_number);

                        // Handle record variant.
                        switch (processed_record.payload) {
                            .handshake => |payload| break :handshake_payload payload,

                            .acknowledgements => |*payload| {
                                if (@FieldType(CurrentState, "retransmitter") == void) {
                                    return .{ HandleDataResult.nextRecord(incoming_reader.*), null };
                                }
                                const acknowledgements = handshake.RecordAcknowledgements.from(payload) catch |err| {
                                    log.debug("Discarding acknowledgement record (cause={s})", .{@errorName(err)});
                                    return .{ HandleDataResult.nextRecord(incoming_reader.*), null };
                                };
                                const outgoing_writers = state.triggerRetransmission(
                                    &self.context,
                                    acknowledgements,
                                    outgoing_buffers,
                                ) catch |err| {
                                    log.debug("Discarding acknowledgement record (cause={s})", .{@errorName(err)});
                                    return .{ HandleDataResult.nextRecord(incoming_reader.*), null };
                                };
                                return .{ .{
                                    .processing_state = PacketProcessingState.nextRecord(incoming_reader.*),
                                    .timer = .unchanged,
                                    .outgoing_writers = outgoing_writers,
                                }, null };
                            },

                            .alert => |payload| {
                                alert.handlePayload(log, payload) catch |err|
                                    log.debug("Discarding alert record (cause={s})", .{@errorName(err)});
                                return .{ HandleDataResult.nextRecord(incoming_reader.*), null };
                            },
                        }
                    },
                    .pending_handshake_payload => |payload| payload,
                    .done => unreachable,
                };

                // Decode the next handshake message fragment from the handshake payload.
                const incoming_message_fragment = handshake.MessageFragment.decode(
                    log,
                    incoming_handshake_payload.epoch,
                    &incoming_handshake_payload.reader,
                ) catch |err| {
                    log.debug("Discarding record (cause={s})", .{@errorName(err)});
                    return .{ HandleDataResult.nextRecord(incoming_reader.*), null };
                };

                // Validate epoch, handshake type and handshake message sequence number.
                if (incoming_message_fragment.epoch != CurrentState.expected_epoch) {
                    log.debug("Discarding handshake fragment (cause: unexpected epoch {d}, expected {d})", .{
                        incoming_message_fragment.epoch,
                        CurrentState.expected_epoch,
                    });
                    return .{ HandleDataResult
                        .nextHandshakeFragment(incoming_reader.*, incoming_handshake_payload), null };
                }
                if (incoming_message_fragment.header.sequence_number != self.context.remote_message_counter.counter.value.value) {
                    log.debug(
                        "Discarding handshake fragment (cause: unexpected handshake message sequence number {d}, expected {d})",
                        .{ incoming_message_fragment.header.sequence_number, self.context.remote_message_counter.counter.value.value },
                    );
                    return .{ HandleDataResult
                        .nextHandshakeFragment(incoming_reader.*, incoming_handshake_payload), null };
                }
                if (incoming_message_fragment.header.type != CurrentState.expected_type) {
                    log.debug(
                        "Discarding handshake fragment (cause: unexpected handshake message type {s}, expected {s})",
                        .{
                            std.enums.tagName(std.crypto.tls.HandshakeType, incoming_message_fragment.header.type) orelse "?",
                            @tagName(CurrentState.expected_type),
                        },
                    );
                    return .{ HandleDataResult
                        .nextHandshakeFragment(incoming_reader.*, incoming_handshake_payload), null };
                }

                // Reassemble message fragments into a handshake message.
                const incoming_message = handshake.MessageReassembler.initOrAdd(
                    @TypeOf(state.*).log,
                    &self.context.message_reassembly_buffer,
                    &state.message_reassembler,
                    incoming_message_fragment,
                ) catch |err| {
                    log.debug("Discarding handshake fragment (cause={s})", .{@errorName(err)});
                    return .{ HandleDataResult
                        .nextHandshakeFragment(incoming_reader.*, incoming_handshake_payload), null };
                } orelse {
                    return .{ HandleDataResult
                        .nextHandshakeFragment(incoming_reader.*, incoming_handshake_payload), null };
                };
                break :incoming_message .{ incoming_handshake_payload, incoming_message };
            },
        };

        // Handle the handshake message and determine the next state.
        const Result = struct {
            state: union(enum) { next: State, done: crypto.ApplicationCipher.Variant },
            timer: retransmission.Timer = .remove,
            outgoing_writers: [2]?std.Io.Writer = .{ null, null },
        };
        const result: Result = result: switch (self.state) {
            .server_expect_client_hello => |state| {
                const next_state, const outgoing_writers =
                    try state.handleMessage(&self.context, incoming_message, outgoing_buffers);
                break :result .{
                    .state = .{ .next = extension.meta.unionMap(State, next_state) },
                    .timer = retransmission.Timer.default,
                    .outgoing_writers = outgoing_writers,
                };
            },
            .server_expect_certificate => |*state| {
                const next_state = try state.handleMessage(incoming_message);
                break :result .{ .state = .{ .next = .{ .server_expect_certificate_verify = next_state } } };
            },
            .server_expect_certificate_verify => |*state| {
                const next_state = try state.handleMessage(incoming_message);
                break :result .{ .state = .{ .next = .{ .server_expect_finished = next_state } } };
            },
            .server_expect_finished => |*state| {
                try state.handleMessage(incoming_message);
                break :result .{ .state = .{ .done = state.application_cipher } };
            },
        };
        switch (result.state) {
            // Enter next handshake phase.
            .next => |next| {
                _ = self.context.remote_message_counter.counter.next() catch return error.RetryAttemptsExceeded;
                switch (self.state) {
                    inline else => |state| {
                        const log = @TypeOf(state).log;
                        if (std.meta.activeTag(self.state) != std.meta.activeTag(next)) {
                            log.debug("State {s} -> {s}", .{ @tagName(self.state), @tagName(next) });
                        }
                    },
                }
                self.state = next;
                return .{ .{
                    .processing_state = PacketProcessingState.nextHandshakePayload(
                        incoming_reader.*,
                        incoming_handshake_payload,
                    ),
                    .timer = result.timer,
                    .outgoing_writers = result.outgoing_writers,
                }, null };
            },

            // Exit the handshake phase.
            .done => |application_cipher| {
                // Ensure there are no remaining bytes in the record.
                if (incoming_handshake_payload.reader.bufferedLen() > 0) {
                    return error.UnexpectedRemainingRecordData;
                }
                return .{ .{
                    .processing_state = PacketProcessingState.nextRecord(incoming_reader.*),
                    .timer = result.timer,
                    .outgoing_writers = result.outgoing_writers,
                }, application_cipher };
            },
        }
    }

    inline fn handleTimeout(
        self: *@This(),
        outgoing_buffers: *[2][packet.OutgoingPacket.capacity]u8,
    ) !struct { Timer, [2]?std.Io.Writer } {
        switch (self.state) {
            inline else => |*state| {
                if (@FieldType(@TypeOf(state.*), "retransmitter") == void) return .{ .remove, .{ null, null } };
                const outgoing_writers = try state
                    .triggerRetransmission(&self.context, null, outgoing_buffers);
                return .{
                    if (outgoing_writers[0] != null) retransmission.Timer.default else .remove,
                    outgoing_writers,
                };
            },
        }
    }
};

const ApplicationPhase = struct {
    cipher: crypto.ApplicationCipher.Variant,
};

pub const Timer = retransmission.Timer;

// TODO: Support more crypto:
//
// - cipher suites: AEGIS-128L-SHA256, AEGIS-256-SHA512, (AES-128-GCM-SHA256, AES-256-GCM-SHA-384), CHACHA20-POLY1305-SHA256
// - signature algorithms: ecdsa_secp384r1_sha384, ([ecdsa_secp256r1_sha256])
// - groups/key share: (x25519_ml_kem768), [secp384r1], [x25519], [secp256r1]
pub const DtlsTransport = struct {
    const log = std.log.scoped(.dtls_transport);

    allocator: std.mem.Allocator,
    state: union(enum) {
        handshake: *HandshakePhase,
        application: ApplicationPhase,
    },

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        secrets_writer: ?*std.Io.Writer,
        role: Role,
    ) error{OutOfMemory}!@This() {
        const handshake_phase = try allocator.create(HandshakePhase);
        handshake_phase.* = .{
            .context = .{
                .secrets_logger = if (secrets_writer) |writer| .{ .writer = writer } else null,
            },
            .state = switch (role) {
                .client => @panic("TODO"),
                .server => .{ .server_expect_client_hello = .{
                    .crypto_material = handshake.CryptoMaterial.init(io),
                } },
            },
        };
        return .{
            .allocator = allocator,
            .state = .{ .handshake = handshake_phase },
        };
    }

    pub fn deinit(self: @This()) void {
        switch (self.state) {
            .application => {},
            .handshake => |handshake_phase| self.allocator.destroy(handshake_phase),
        }
    }

    pub inline fn handleData(
        self: *@This(),
        incoming_reader: *std.Io.Reader,
        incoming_packet_state: *PacketProcessingState,
        outgoing_buffers: *[2][packet.OutgoingPacket.capacity]u8,
    ) !HandleDataResult {
        switch (self.state) {
            .application => @panic("TODO"),
            .handshake => |handshake_phase| {
                const result, const maybe_application_cipher = try handshake_phase.handleData(
                    incoming_reader,
                    incoming_packet_state,
                    outgoing_buffers,
                );
                if (maybe_application_cipher) |application_cipher| {
                    log.info("Handshake complete", .{});
                    self.state = .{ .application = .{ .cipher = application_cipher } };
                }
                return result;
            },
        }
    }

    pub inline fn handleTimeout(
        self: *@This(),
        outgoing_buffers: *[2][packet.OutgoingPacket.capacity]u8,
    ) !struct { Timer, [2]?std.Io.Writer } {
        return switch (self.state) {
            .application => .{ .remove, .{ null, null } },
            .handshake => |handshake_phase| handshake_phase.handleTimeout(outgoing_buffers),
        };
    }
};
