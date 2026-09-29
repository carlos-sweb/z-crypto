//! HOTP (RFC 4226) and TOTP (RFC 6238) one-time passwords, HMAC-SHA1 as
//! both RFCs mandate -- see hmac.zig's doc comment for why that's a
//! different security property than the excluded raw-SHA1 hash.
const std = @import("std");
const hmac = @import("hmac.zig");

const pow10 = [_]u32{ 1, 10, 100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000, 100_000_000, 1_000_000_000 };
pub const max_window = 10;
pub const Error = error{
    InvalidDigits,
    BufferTooSmall,
    InvalidStep,
    InvalidTimestamp,
    WindowTooLarge,
};

/// HOTP (RFC 4226 SS5.3). `secret` is the raw (already base32-decoded)
/// key. `digits` is typically 6 (RFC default) or 8. Writes the
/// zero-padded decimal code into `buf` (must be >= digits long) and
/// returns the written slice.
pub fn hotp(secret: []const u8, counter: u64, digits: u8, buf: []u8) Error![]const u8 {
    const digit_count = try validateDigits(digits, buf);

    var counter_bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &counter_bytes, counter, .big);

    const mac = hmac.hmacSha1(secret, &counter_bytes);

    const offset: usize = mac[19] & 0x0F;
    const p = (@as(u32, mac[offset] & 0x7F) << 24) |
        (@as(u32, mac[offset + 1]) << 16) |
        (@as(u32, mac[offset + 2]) << 8) |
        @as(u32, mac[offset + 3]);

    var code = p % pow10[digit_count];
    var i: usize = digit_count;
    while (i > 0) {
        i -= 1;
        buf[i] = @as(u8, @intCast(code % 10)) + '0';
        code /= 10;
    }
    return buf[0..digit_count];
}

/// TOTP (RFC 6238): `unix_time`/`step_seconds` (default step 30) select
/// the counter fed to `hotp`.
pub fn totp(secret: []const u8, unix_time: i64, step_seconds: u64, digits: u8, buf: []u8) Error![]const u8 {
    try validateTimestamp(unix_time, step_seconds);
    const counter: u64 = @intCast(@divTrunc(unix_time, @as(i64, @intCast(step_seconds))));
    return hotp(secret, counter, digits, buf);
}

/// Same as `totp`, reading the current time from `io` instead of a
/// caller-supplied timestamp -- same `std.Io.Clock.real` pattern
/// `z-uuid`'s `v7` uses (Zig 0.16 has no `std.time.milliTimestamp`
/// global).
pub fn totpNow(secret: []const u8, io: std.Io, step_seconds: u64, digits: u8, buf: []u8) Error![]const u8 {
    const ts = std.Io.Clock.real.now(io);
    const unix_s: i64 = @intCast(@divFloor(ts.nanoseconds, std.time.ns_per_s));
    return totp(secret, unix_s, step_seconds, digits, buf);
}

/// Verifies `code` against TOTP values in a `+/- window` step tolerance
/// around `unix_time` (clock drift forgiveness). `window = 0` means
/// exact-step-only.
pub fn verifyTotp(secret: []const u8, code: []const u8, unix_time: i64, step_seconds: u64, digits: u8, window: u32) Error!bool {
    try validateTimestamp(unix_time, step_seconds);
    if (digits == 0 or digits > 9) return error.InvalidDigits;
    if (window > max_window) return error.WindowTooLarge;
    if (code.len != digits) return false;

    const counter: u64 = @intCast(@divTrunc(unix_time, @as(i64, @intCast(step_seconds))));
    var buf: [9]u8 = undefined;

    const current = try hotp(secret, counter, digits, buf[0..digits]);
    if (std.crypto.timing_safe.compare(u8, current, code, .big) == .eq) return true;

    var offset: u32 = 1;
    while (offset <= window) : (offset += 1) {
        const offset_u64: u64 = offset;
        if (counter >= offset_u64) {
            const previous = try hotp(secret, counter - offset_u64, digits, buf[0..digits]);
            if (std.crypto.timing_safe.compare(u8, previous, code, .big) == .eq) return true;
        }
        if (counter <= std.math.maxInt(u64) - offset_u64) {
            const next = try hotp(secret, counter + offset_u64, digits, buf[0..digits]);
            if (std.crypto.timing_safe.compare(u8, next, code, .big) == .eq) return true;
        }
    }
    return false;
}

fn validateDigits(digits: u8, buf: []u8) Error!usize {
    if (digits == 0 or digits > 9) return error.InvalidDigits;
    if (buf.len < digits) return error.BufferTooSmall;
    return digits;
}

fn validateTimestamp(unix_time: i64, step_seconds: u64) Error!void {
    if (unix_time < 0) return error.InvalidTimestamp;
    if (step_seconds == 0 or step_seconds > std.math.maxInt(i64)) return error.InvalidStep;
}
