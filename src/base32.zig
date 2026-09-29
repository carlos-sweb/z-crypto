//! RFC 4648 base32, uppercase alphabet (`A-Z2-7`) -- how TOTP secrets are
//! distributed for QR codes and manual entry (e.g. `JBSWY3DPEHPK3PXP`).
const std = @import("std");
const Allocator = std.mem.Allocator;

const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub const EncodeError = Allocator.Error || error{Overflow};
pub const DecodeError = Allocator.Error || error{
    InvalidCharacter,
    InvalidPadding,
    InvalidLength,
    InvalidTrailingBits,
    Overflow,
};

/// Encodes `data`, padding the output to a multiple of 8 characters with
/// `=` (the RFC 4648 standard form).
pub fn encodeAlloc(allocator: Allocator, data: []const u8) EncodeError![]u8 {
    const groups = data.len / 5;
    const full_groups_len = try std.math.mul(usize, groups, 8);
    const tail_len: usize = if (data.len % 5 == 0) 0 else 8;
    const out_len = try std.math.add(usize, full_groups_len, tail_len);
    const out = try allocator.alloc(u8, out_len);
    errdefer allocator.free(out);
    @memset(out, '=');

    var bit_buf: u64 = 0;
    var bits: u6 = 0;
    var out_idx: usize = 0;
    for (data) |byte| {
        bit_buf = (bit_buf << 8) | byte;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            const idx: u5 = @truncate((bit_buf >> bits) & 0x1F);
            out[out_idx] = alphabet[idx];
            out_idx += 1;
        }
    }
    if (bits > 0) {
        const idx: u5 = @truncate((bit_buf << (5 - bits)) & 0x1F);
        out[out_idx] = alphabet[idx];
        out_idx += 1;
    }
    return out;
}

fn decodeChar(c: u8) DecodeError!u5 {
    return switch (c) {
        'A'...'Z' => @intCast(c - 'A'),
        'a'...'z' => @intCast(c - 'a'),
        '2'...'7' => @intCast(c - '2' + 26),
        else => error.InvalidCharacter,
    };
}

/// Decodes `encoded`, tolerant of missing `=` padding (real-world
/// secrets are usually shown unpadded) and of lowercase input.
pub fn decodeAlloc(allocator: Allocator, encoded: []const u8) DecodeError![]u8 {
    const padding_start = std.mem.indexOfScalar(u8, encoded, '=');
    const data_len = padding_start orelse encoded.len;
    const padding_len = encoded.len - data_len;

    if (padding_len > 0) {
        if (encoded.len % 8 != 0) return error.InvalidPadding;
        for (encoded[data_len..]) |c| if (c != '=') return error.InvalidPadding;
    }

    const remainder = data_len % 8;
    const expected_padding: usize = switch (remainder) {
        0 => 0,
        2 => 6,
        4 => 4,
        5 => 3,
        7 => 1,
        else => return error.InvalidLength,
    };
    if (padding_len > 0 and padding_len != expected_padding) return error.InvalidPadding;

    const groups = data_len / 8;
    const full_groups_len = try std.math.mul(usize, groups, 5);
    const tail_len: usize = switch (remainder) {
        0 => 0,
        2 => 1,
        4 => 2,
        5 => 3,
        7 => 4,
        else => unreachable,
    };
    const out_len = try std.math.add(usize, full_groups_len, tail_len);
    const out = try allocator.alloc(u8, out_len);
    errdefer allocator.free(out);

    var bit_buf: u64 = 0;
    var bits: u6 = 0;
    var out_idx: usize = 0;
    for (encoded[0..data_len]) |c| {
        const val = try decodeChar(c);
        bit_buf = (bit_buf << 5) | val;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            out[out_idx] = @truncate((bit_buf >> bits) & 0xFF);
            out_idx += 1;
        }
    }
    if (bits > 0 and (bit_buf & ((@as(u64, 1) << bits) - 1)) != 0) return error.InvalidTrailingBits;
    return out;
}
