const std = @import("std");

const der = @import("der.zig");
const integer = @import("integer.zig");

const oid = struct {
    fn Oid(value: comptime_int) type {
        return struct {
            const Type = std.math.ByteAlignedInt(@Int(.unsigned, integer.bitsRequired(value)));
            const raw = value;
            const length = @divExact(@bitSizeOf(Type), 8);

            inline fn equals(other: []const u8) bool {
                if (other.len != length) return false;
                return std.mem.readInt(Type, other[0..length], .big) == value;
            }
        };
    }

    // 2.5.4.3 (Common name)
    const common_name = Oid(0x55_04_03);

    const spki = struct {
        const algorithm = struct {
            // 1.2.840.10045.2.1 (Elliptic curve public key)
            const ec_public_key = Oid(0x2a_86_48_ce_3d_02_01);
        };

        const ec_parameters = struct {
            const named_curve = struct {
                // 1.2.840.10045.3.1.7 (secp256r1)
                const secp256r1 = Oid(0x2a_86_48_ce_3d_03_01_07);
            };
        };
    };

    const signature_algorithm = struct {
        // 1.2.840.10045.4.3.2 (ECDSA with SHA-256)
        const ecdsa_sha256 = Oid(0x2a_86_48_ce_3d_04_03_02);
    };
};

// The values here are mostly hard-coded. Throw the values into a ASN.1 decoder (e.g.
// https://lapo.it/asn1js) to view them in detail or see https://tls12.xargs.org/certificate.html
// for a detailed explanation of certificate bytes.
const Certificate = struct {
    const CommonName = der.composable.TagLengthValue(
        .u_c_sequence,
        @as(der.composable.TagLengthValue(
            .u_c_set,
            @as(der.composable.TagLengthValue(
                .u_c_sequence,
                @as(packed struct {
                    name: der.composable.TagLengthValue(.u_string_utf8, "😽") = .{},

                    // OID 2.5.4.3 (Common name)
                    oid: der.composable.TagLengthValue(.u_oid, oid.common_name.raw) = .{},
                }, .{}),
            ), .{}),
        ), .{}),
    );

    // 1. Certificate.
    const ToBeSignedCertificate = der.composable.TagLengthValue(
        .u_c_sequence,
        packed struct {
            // 1.7. SubjectPublicKeyInfo.
            subject_public_key_info: der.composable.TagLengthValue(
                .u_c_sequence,
                packed struct {
                    // SEC1 encoded, uncompressed P256 public key.
                    public_key: der.composable.TagLengthValue(
                        .u_bitstring,
                        packed struct {
                            sec1_encoded: u520,
                            bitstring_unused_bits: u8 = 0x00,
                        },
                    ),
                    algorithm: der.composable.TagLengthValue(
                        .u_c_sequence,
                        @as(packed struct {
                            // OID: 1.2.840.10045.3.1.7 (secp256r1)
                            parameters: der.composable.TagLengthValue(.u_oid, oid.spki.ec_parameters.named_curve.secp256r1.raw) = .{},

                            // OID: 1.2.840.10045.2.1 (Elliptic curve public key)
                            algorithm: der.composable.TagLengthValue(.u_oid, oid.spki.algorithm.ec_public_key.raw) = .{},
                        }, .{}),
                    ) = .{},
                },
            ),

            // 1.6. Subject: Common name.
            subject: CommonName = .{},

            // 1.5. Validity (_not before_ and _not after_).
            validity: der.composable.TagLengthValue(.u_c_sequence, packed struct {
                not_after: der.DateTime.Encoded,
                not_before: der.DateTime.Encoded,
            }),

            // 1.4. Issuer: Common name.
            issuer: CommonName = .{},

            // 1.3. AlgorithmIdentifier: ECDSA with SHA-256.
            signature_algorithm: SignatureAlgorithm = .{},

            // 1.2. CertificateSerialNumber.
            serial_number: der.composable.TagLengthValue(.u_integer, u64),

            // 1.1. Certificate version 3.
            version: der.composable.TagLengthValue(
                .cs_c_version,
                @as(der.composable.TagLengthValue(.u_integer, 2), .{}),
            ) = .{},
        },
    );

    // 2. AlgorithmIdentifier: ECDSA with SHA-256.
    const SignatureAlgorithm = der.composable.TagLengthValue(
        .u_c_sequence,
        @as(der.composable.TagLengthValue(
            .u_oid,
            // OID 1.2.840.10045.4.3.2 (ECDSA with SHA-256)
            oid.signature_algorithm.ecdsa_sha256.raw,
        ), .{}),
    );
};

pub fn encodeSelfSigned(
    writer: *std.Io.Writer,
    now: std.Io.Clock.Timestamp,
    signing_key: std.crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair,
    signer: *std.crypto.sign.ecdsa.EcdsaP256Sha256.Signer,
) error{ IdentityElement, NonCanonical, WriteFailed, UnsupportedLength }!void {
    const validity = der.DateTime.spanUntil10Days(now);
    const public_key_sec1 = signing_key.public_key.toUncompressedSec1();

    // Generate serial number by hashing the public signing key and truncating it to 8 bytes.
    //
    // Note: We overwrite the two most significant bits of `serial_number` with `01` to not have
    // to bother with the complicated dynamic length ASN.1 integer encoding. This way, it can be
    // encoded as a plain big-endian u64.
    //
    // SECURITY: Pretty much irrelevant. It's a self-signed certificate that's not meant to be
    // stored or used for pinning purposes. It just needs to be unique.
    const serial_number = blk: {
        var serial_number: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(&public_key_sec1, &serial_number, .{});
        serial_number[0] = (serial_number[0] | 0b0100_0000) & 0b0111_1111;
        break :blk serial_number[0..8];
    };

    // Create the certificate to be signed.
    const certificate: Certificate.ToBeSignedCertificate = .{ .value = .{
        .serial_number = .{ .value = std.mem.readInt(u64, serial_number, .big) },
        .validity = .{ .value = .{
            .not_before = validity.@"0".encode(),
            .not_after = validity.@"1".encode(),
        } },
        .subject_public_key_info = .{ .value = .{ .public_key = .{ .value = .{
            .sec1_encoded = std.mem.readInt(u520, &signing_key.public_key.toUncompressedSec1(), .big),
        } } } },
    } };

    // Sign the certificate.
    var der_signature_buffer: [std.crypto.sign.ecdsa.EcdsaP256Sha256.Signature.der_encoded_length_max]u8 = undefined;
    const der_signature = blk: {
        const CertificateInt = @Int(.unsigned, @bitSizeOf(@TypeOf(certificate)));
        var certificate_bytes: [@divExact(@bitSizeOf(CertificateInt), 8)]u8 = undefined;
        std.mem.writeInt(std.math.ByteAlignedInt(CertificateInt), &certificate_bytes, @bitCast(certificate), .big);
        signer.update(&certificate_bytes);
        const der_signature = (try signer.finalize()).toDer(&der_signature_buffer);
        break :blk der_signature;
    };

    // Encode the whole X.509 certificate.
    try der.TagLength.encode(.{
        .tag = .u_c_sequence,
        .length = Certificate.ToBeSignedCertificate.length +
            Certificate.SignatureAlgorithm.length +
            der.TagLength.length_short +
            1 + der_signature.len,
    }, writer);
    try writer.writeStruct(certificate, .big);
    try writer.writeStruct(@as(Certificate.SignatureAlgorithm, .{}), .big);
    try der.TagLength.encode(.{ .tag = .u_bitstring, .length = 1 + der_signature.len }, writer);
    try writer.writeByte(0); // Number of unused bits in the BITSTRING.
    try writer.writeAll(der_signature);
}

inline fn decodeDerValue(reader: *std.Io.Reader, expected_tag: der.Tag) !std.Io.Reader {
    const item = try der.TagLengthValue.decode(reader);
    if (item.tag_length.tag != expected_tag) return error.InvalidCertificate;
    return std.Io.Reader.fixed(item.value);
}

pub const PublicKey = union(enum) {
    secp256r1: std.crypto.sign.ecdsa.EcdsaP256Sha256.PublicKey,

    pub fn decodeFromCertificate(x509_reader: *std.Io.Reader) error{
        ReadFailed,
        EndOfStream,
        UnsupportedLength,
        InvalidCertificate,
        UnsupportedVersion,
        UnsupportedAlgorithm,
        InvalidPublicKey,
    }!@This() {
        // Entrypoint is a sequence.
        var reader = try decodeDerValue(x509_reader, .u_c_sequence);

        // First item is the certificate, another sequence.
        //
        // Note: Remaining items are the signature algorithm and the signature... which we don't care about.
        reader = try decodeDerValue(&reader, .u_c_sequence);

        // First item in the certificate is the version (or v1 if omitted).
        //
        // The version tells us where the public key info is in the sequence.
        const skip_length: u3 = skip_length: {
            const item = try der.TagLengthValue.decode(&reader);
            switch (item.tag_length.tag) {
                .cs_c_version => {
                    var item_reader = std.Io.Reader.fixed(item.value);
                    const version = try der.TagLengthValue.decode(&item_reader);
                    if (version.tag_length.tag != .u_integer or version.value.len != 1) return error.InvalidCertificate;
                    switch (version.value[0]) {
                        0...2 => break :skip_length 5,
                        else => return error.UnsupportedVersion,
                    }
                },
                else => break :skip_length 4,
            }
        };

        // Skip over the required amount of sequences.
        for (0..skip_length) |_| {
            const item = try der.TagLength.decode(&reader);
            try reader.discardAll(item.length);
        }

        // Decode the public key from the public key info.
        reader = try decodeDerValue(&reader, .u_c_sequence);
        {
            var algorithm_reader = try decodeDerValue(&reader, .u_c_sequence);
            {
                const algorithm_tlv = try der.TagLengthValue.decode(&algorithm_reader);
                if (algorithm_tlv.tag_length.tag != .u_oid) return error.InvalidCertificate;
                if (!oid.spki.algorithm.ec_public_key.equals(algorithm_tlv.value)) return error.UnsupportedAlgorithm;
            }
            {
                const parameters_tlv = try der.TagLengthValue.decode(&algorithm_reader);
                if (parameters_tlv.tag_length.tag != .u_oid) return error.InvalidCertificate;
                if (!oid.spki.ec_parameters.named_curve.secp256r1.equals(parameters_tlv.value)) return error.UnsupportedAlgorithm;
            }
        }
        reader = try decodeDerValue(&reader, .u_bitstring);
        if (try reader.takeByte() != 0) return error.InvalidCertificate; // unused bits should be zero
        const public_key = std.crypto.sign.ecdsa.EcdsaP256Sha256.PublicKey.fromSec1(reader.buffered()) catch
            return error.InvalidPublicKey;
        return .{ .secp256r1 = public_key };
    }
};
