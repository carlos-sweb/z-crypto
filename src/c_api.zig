//! Host-agnostic C-ABI v1 layer for `z-crypto` (`libzcrypto.a` / `libzcrypto.so`).
//!
//! Exposes all 9 cryptographic namespaces (uuid, random, hash, hmac, aead,
//! password, base32, totp, jws). Maintains 0 module-level `var` and 0
//! `threadlocal` state, uses `std.heap.smp_allocator` (zero libc dependency
//! for static builds), and uses a non-NULL static `const` sentinel for valid
//! empty buffers so `NULL && len == 0` unambiguously signals error/OOM.
const std = @import("std");
const Allocator = std.mem.Allocator;
const zcrypto = @import("zcrypto.zig");

const alloc: Allocator = std.heap.smp_allocator;

pub const ZCRYPTO_ABI_VERSION: u32 = 1;

pub const ZCRYPTO_ERR_OK: u32 = 0;
pub const ZCRYPTO_ERR_OUT_OF_MEMORY: u32 = 1;
pub const ZCRYPTO_ERR_INVALID_ARGUMENT: u32 = 2;
pub const ZCRYPTO_ERR_INVALID_RANGE: u32 = 3;
pub const ZCRYPTO_ERR_INVALID_KEY_LENGTH: u32 = 4;
pub const ZCRYPTO_ERR_AUTHENTICATION_FAILED: u32 = 5;
pub const ZCRYPTO_ERR_INVALID_ENCODING: u32 = 6;
pub const ZCRYPTO_ERR_INVALID_DIGITS: u32 = 7;
pub const ZCRYPTO_ERR_INVALID_STEP: u32 = 8;
pub const ZCRYPTO_ERR_INVALID_TOKEN: u32 = 9;
pub const ZCRYPTO_ERR_CRYPTO_FAILED: u32 = 10;

pub const ZCryptoBytes = extern struct {
    ptr: ?[*]const u8,
    len: usize,
};

pub const ZCryptoJwsVerified = extern struct {
    header: ZCryptoBytes,
    payload: ZCryptoBytes,
    err_code: u32,
};

const null_bytes: ZCryptoBytes = .{ .ptr = null, .len = 0 };
const empty_sentinel: [1]u8 = .{0};

inline fn emptyBytes() ZCryptoBytes {
    return .{ .ptr = &empty_sentinel, .len = 0 };
}

inline fn setErr(out_err: ?*u32, code: u32) void {
    if (out_err) |p| p.* = code;
}

inline fn reqSlice(ptr: ?[*]const u8, len: usize) []const u8 {
    if (len == 0) return "";
    const p = ptr orelse return "";
    return p[0..len];
}

inline fn optSlice(ptr: ?[*]const u8, len: usize) ?[]const u8 {
    const p = ptr orelse return null;
    if (len == 0) return "";
    return p[0..len];
}

fn fromOwnedSlice(owned: []u8) ZCryptoBytes {
    if (owned.len == 0) {
        alloc.free(owned);
        return emptyBytes();
    }
    return .{ .ptr = owned.ptr, .len = owned.len };
}

fn freeBytes(b: ZCryptoBytes) void {
    const p = b.ptr orelse return;
    if (b.len == 0 or p == &empty_sentinel) return;
    alloc.free(p[0..b.len]);
}

// ============================================================================
// Metadata & memory
// ============================================================================

export fn zcrypto_abi_version() callconv(.c) u32 {
    return ZCRYPTO_ABI_VERSION;
}

export fn zcrypto_version() callconv(.c) [*:0]const u8 {
    return zcrypto.version;
}

export fn zcrypto_bytes_free(b: ZCryptoBytes) callconv(.c) void {
    freeBytes(b);
}

export fn zcrypto_jws_verified_free(v: ZCryptoJwsVerified) callconv(.c) void {
    freeBytes(v.header);
    freeBytes(v.payload);
}

// ============================================================================
// UUID (RFC 9562 v4 & v7)
// ============================================================================

fn formatUuid(bytes: [16]u8, out: *[36]u8) void {
    const hex = "0123456789abcdef";
    var o: usize = 0;
    for (bytes, 0..) |b, i| {
        if (i == 4 or i == 6 or i == 8 or i == 10) {
            out[o] = '-';
            o += 1;
        }
        out[o] = hex[b >> 4];
        out[o + 1] = hex[b & 0x0f];
        o += 2;
    }
}

export fn zcrypto_uuid_v4(out: ?*[36]u8) callconv(.c) void {
    const dst = out orelse return;
    var io_t: std.Io.Threaded = .init_single_threaded;
    const source: std.Random.IoSource = .{ .io = io_t.io() };
    var bytes: [16]u8 = undefined;
    source.interface().bytes(&bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    formatUuid(bytes, dst);
}

export fn zcrypto_uuid_v7(out: ?*[36]u8) callconv(.c) void {
    const dst = out orelse return;
    var io_t: std.Io.Threaded = .init_single_threaded;
    const io = io_t.io();
    const ts = std.Io.Clock.real.now(io);
    const ms_i64: i64 = @intCast(@divFloor(ts.nanoseconds, std.time.ns_per_ms));
    const ms: u48 = @intCast(@max(ms_i64, 0));

    const source: std.Random.IoSource = .{ .io = io };
    var bytes: [16]u8 = undefined;
    source.interface().bytes(&bytes);
    bytes[0] = @intCast((ms >> 40) & 0xff);
    bytes[1] = @intCast((ms >> 32) & 0xff);
    bytes[2] = @intCast((ms >> 24) & 0xff);
    bytes[3] = @intCast((ms >> 16) & 0xff);
    bytes[4] = @intCast((ms >> 8) & 0xff);
    bytes[5] = @intCast(ms & 0xff);
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    formatUuid(bytes, dst);
}

// ============================================================================
// Random (CSPRNG)
// ============================================================================

export fn zcrypto_random_bytes(out: ?[*]u8, len: usize) callconv(.c) void {
    if (len == 0) return;
    const dst = out orelse return;
    var io_t: std.Io.Threaded = .init_single_threaded;
    const source: std.Random.IoSource = .{ .io = io_t.io() };
    source.interface().bytes(dst[0..len]);
}

export fn zcrypto_random_int(min: i64, max: i64, out: ?*i64) callconv(.c) u32 {
    const dst = out orelse return ZCRYPTO_ERR_INVALID_ARGUMENT;
    if (min > max) return ZCRYPTO_ERR_INVALID_RANGE;
    var io_t: std.Io.Threaded = .init_single_threaded;
    const source: std.Random.IoSource = .{ .io = io_t.io() };
    dst.* = source.interface().intRangeAtMost(i64, min, max);
    return ZCRYPTO_ERR_OK;
}

export fn zcrypto_random_string(
    len: usize,
    alphabet: ?[*]const u8,
    alphabet_len: usize,
    out_err: ?*u32,
) callconv(.c) ZCryptoBytes {
    setErr(out_err, ZCRYPTO_ERR_OK);
    const alpha_opt = optSlice(alphabet, alphabet_len);
    var io_t: std.Io.Threaded = .init_single_threaded;
    const s = zcrypto.random.randomString(alloc, io_t.io(), len, alpha_opt) catch |err| {
        const code: u32 = switch (err) {
            error.OutOfMemory => ZCRYPTO_ERR_OUT_OF_MEMORY,
            else => ZCRYPTO_ERR_INVALID_ARGUMENT,
        };
        setErr(out_err, code);
        return null_bytes;
    };
    return fromOwnedSlice(s);
}

// ============================================================================
// Hash
// ============================================================================

export fn zcrypto_hash_sha256(data: ?[*]const u8, len: usize, out: ?*[32]u8) callconv(.c) void {
    const dst = out orelse return;
    dst.* = zcrypto.hash.sha256(reqSlice(data, len));
}

export fn zcrypto_hash_sha512(data: ?[*]const u8, len: usize, out: ?*[64]u8) callconv(.c) void {
    const dst = out orelse return;
    dst.* = zcrypto.hash.sha512(reqSlice(data, len));
}

export fn zcrypto_hash_blake3(data: ?[*]const u8, len: usize, out: ?*[32]u8) callconv(.c) void {
    const dst = out orelse return;
    dst.* = zcrypto.hash.blake3(reqSlice(data, len));
}

// ============================================================================
// HMAC
// ============================================================================

export fn zcrypto_hmac_sha256(
    key: ?[*]const u8,
    key_len: usize,
    data: ?[*]const u8,
    data_len: usize,
    out: ?*[32]u8,
) callconv(.c) void {
    const dst = out orelse return;
    dst.* = zcrypto.hmac.hmacSha256(reqSlice(key, key_len), reqSlice(data, data_len));
}

export fn zcrypto_hmac_sha512(
    key: ?[*]const u8,
    key_len: usize,
    data: ?[*]const u8,
    data_len: usize,
    out: ?*[64]u8,
) callconv(.c) void {
    const dst = out orelse return;
    dst.* = zcrypto.hmac.hmacSha512(reqSlice(key, key_len), reqSlice(data, data_len));
}

// ============================================================================
// AEAD (XChaCha20-Poly1305)
// ============================================================================

export fn zcrypto_aead_encrypt(
    key: ?[*]const u8,
    key_len: usize,
    plaintext: ?[*]const u8,
    plaintext_len: usize,
    aad: ?[*]const u8,
    aad_len: usize,
    out_err: ?*u32,
) callconv(.c) ZCryptoBytes {
    setErr(out_err, ZCRYPTO_ERR_OK);
    const key_s = reqSlice(key, key_len);
    if (key_s.len != zcrypto.aead.key_length) {
        setErr(out_err, ZCRYPTO_ERR_INVALID_KEY_LENGTH);
        return null_bytes;
    }
    var key_arr: [zcrypto.aead.key_length]u8 = undefined;
    @memcpy(&key_arr, key_s);
    const pt = reqSlice(plaintext, plaintext_len);
    const aad_s = optSlice(aad, aad_len) orelse "";

    var io_t: std.Io.Threaded = .init_single_threaded;
    const blob = zcrypto.aead.encrypt(alloc, io_t.io(), key_arr, pt, aad_s) catch |err| {
        setErr(out_err, if (err == error.OutOfMemory) ZCRYPTO_ERR_OUT_OF_MEMORY else ZCRYPTO_ERR_CRYPTO_FAILED);
        return null_bytes;
    };
    return fromOwnedSlice(blob);
}

export fn zcrypto_aead_decrypt(
    key: ?[*]const u8,
    key_len: usize,
    blob: ?[*]const u8,
    blob_len: usize,
    aad: ?[*]const u8,
    aad_len: usize,
    out_err: ?*u32,
) callconv(.c) ZCryptoBytes {
    setErr(out_err, ZCRYPTO_ERR_OK);
    const key_s = reqSlice(key, key_len);
    if (key_s.len != zcrypto.aead.key_length) {
        setErr(out_err, ZCRYPTO_ERR_INVALID_KEY_LENGTH);
        return null_bytes;
    }
    var key_arr: [zcrypto.aead.key_length]u8 = undefined;
    @memcpy(&key_arr, key_s);
    const blob_s = reqSlice(blob, blob_len);
    const aad_s = optSlice(aad, aad_len) orelse "";

    const pt = zcrypto.aead.decrypt(alloc, key_arr, blob_s, aad_s) catch |err| {
        const code: u32 = switch (err) {
            error.OutOfMemory => ZCRYPTO_ERR_OUT_OF_MEMORY,
            error.AuthenticationFailed => ZCRYPTO_ERR_AUTHENTICATION_FAILED,
            else => ZCRYPTO_ERR_CRYPTO_FAILED,
        };
        setErr(out_err, code);
        return null_bytes;
    };
    return fromOwnedSlice(pt);
}

// ============================================================================
// Password (Argon2id PHC)
// ============================================================================

export fn zcrypto_password_hash(
    password: ?[*]const u8,
    password_len: usize,
    out_err: ?*u32,
) callconv(.c) ZCryptoBytes {
    setErr(out_err, ZCRYPTO_ERR_OK);
    var io_t: std.Io.Threaded = .init_single_threaded;
    const phc = zcrypto.password.hash(alloc, io_t.io(), reqSlice(password, password_len)) catch |err| {
        setErr(out_err, if (err == error.OutOfMemory) ZCRYPTO_ERR_OUT_OF_MEMORY else ZCRYPTO_ERR_CRYPTO_FAILED);
        return null_bytes;
    };
    return fromOwnedSlice(phc);
}

export fn zcrypto_password_verify(
    phc: ?[*]const u8,
    phc_len: usize,
    password: ?[*]const u8,
    password_len: usize,
    out_ok: ?*bool,
) callconv(.c) u32 {
    const ok_ptr = out_ok orelse return ZCRYPTO_ERR_INVALID_ARGUMENT;
    ok_ptr.* = false;
    var io_t: std.Io.Threaded = .init_single_threaded;
    const ok = zcrypto.password.verify(alloc, io_t.io(), reqSlice(phc, phc_len), reqSlice(password, password_len)) catch |err| {
        return if (err == error.OutOfMemory) ZCRYPTO_ERR_OUT_OF_MEMORY else ZCRYPTO_ERR_CRYPTO_FAILED;
    };
    ok_ptr.* = ok;
    return ZCRYPTO_ERR_OK;
}

// ============================================================================
// Base32 (RFC 4648)
// ============================================================================

export fn zcrypto_base32_encode(
    data: ?[*]const u8,
    len: usize,
    out_err: ?*u32,
) callconv(.c) ZCryptoBytes {
    setErr(out_err, ZCRYPTO_ERR_OK);
    const out = zcrypto.base32.encodeAlloc(alloc, reqSlice(data, len)) catch {
        setErr(out_err, ZCRYPTO_ERR_OUT_OF_MEMORY);
        return null_bytes;
    };
    return fromOwnedSlice(out);
}

export fn zcrypto_base32_decode(
    encoded: ?[*]const u8,
    len: usize,
    out_err: ?*u32,
) callconv(.c) ZCryptoBytes {
    setErr(out_err, ZCRYPTO_ERR_OK);
    const out = zcrypto.base32.decodeAlloc(alloc, reqSlice(encoded, len)) catch |err| {
        setErr(out_err, if (err == error.OutOfMemory) ZCRYPTO_ERR_OUT_OF_MEMORY else ZCRYPTO_ERR_INVALID_ENCODING);
        return null_bytes;
    };
    return fromOwnedSlice(out);
}

// ============================================================================
// TOTP / HOTP (RFC 4226 / RFC 6238)
// ============================================================================

fn mapTotpErr(err: anyerror) u32 {
    return switch (err) {
        error.InvalidDigits => ZCRYPTO_ERR_INVALID_DIGITS,
        error.InvalidStep => ZCRYPTO_ERR_INVALID_STEP,
        else => ZCRYPTO_ERR_INVALID_RANGE,
    };
}

export fn zcrypto_hotp(
    secret: ?[*]const u8,
    secret_len: usize,
    counter: u64,
    digits: u8,
    out: ?*[9]u8,
    out_len: ?*usize,
) callconv(.c) u32 {
    const dst = out orelse return ZCRYPTO_ERR_INVALID_ARGUMENT;
    const len_ptr = out_len orelse return ZCRYPTO_ERR_INVALID_ARGUMENT;
    len_ptr.* = 0;
    const code = zcrypto.totp.hotp(reqSlice(secret, secret_len), counter, digits, dst) catch |err| {
        return mapTotpErr(err);
    };
    len_ptr.* = code.len;
    return ZCRYPTO_ERR_OK;
}

export fn zcrypto_totp(
    secret: ?[*]const u8,
    secret_len: usize,
    unix_time: i64,
    step: u64,
    digits: u8,
    out: ?*[9]u8,
    out_len: ?*usize,
) callconv(.c) u32 {
    const dst = out orelse return ZCRYPTO_ERR_INVALID_ARGUMENT;
    const len_ptr = out_len orelse return ZCRYPTO_ERR_INVALID_ARGUMENT;
    len_ptr.* = 0;
    const code = zcrypto.totp.totp(reqSlice(secret, secret_len), unix_time, step, digits, dst) catch |err| {
        return mapTotpErr(err);
    };
    len_ptr.* = code.len;
    return ZCRYPTO_ERR_OK;
}

export fn zcrypto_totp_now(
    secret: ?[*]const u8,
    secret_len: usize,
    step: u64,
    digits: u8,
    out: ?*[9]u8,
    out_len: ?*usize,
) callconv(.c) u32 {
    const dst = out orelse return ZCRYPTO_ERR_INVALID_ARGUMENT;
    const len_ptr = out_len orelse return ZCRYPTO_ERR_INVALID_ARGUMENT;
    len_ptr.* = 0;
    var io_t: std.Io.Threaded = .init_single_threaded;
    const code = zcrypto.totp.totpNow(reqSlice(secret, secret_len), io_t.io(), step, digits, dst) catch |err| {
        return mapTotpErr(err);
    };
    len_ptr.* = code.len;
    return ZCRYPTO_ERR_OK;
}

export fn zcrypto_verify_totp(
    secret: ?[*]const u8,
    secret_len: usize,
    code: ?[*]const u8,
    code_len: usize,
    unix_time: i64,
    step: u64,
    digits: u8,
    window: u32,
    out_ok: ?*bool,
) callconv(.c) u32 {
    const ok_ptr = out_ok orelse return ZCRYPTO_ERR_INVALID_ARGUMENT;
    ok_ptr.* = false;
    const ok = zcrypto.totp.verifyTotp(
        reqSlice(secret, secret_len),
        reqSlice(code, code_len),
        unix_time,
        step,
        digits,
        window,
    ) catch |err| {
        return mapTotpErr(err);
    };
    ok_ptr.* = ok;
    return ZCRYPTO_ERR_OK;
}

// ============================================================================
// JWS (HS256 compact)
// ============================================================================

export fn zcrypto_jws_sign(
    header: ?[*]const u8,
    header_len: usize,
    payload: ?[*]const u8,
    payload_len: usize,
    key: ?[*]const u8,
    key_len: usize,
    out_err: ?*u32,
) callconv(.c) ZCryptoBytes {
    setErr(out_err, ZCRYPTO_ERR_OK);
    const tok = zcrypto.jws.sign(
        alloc,
        reqSlice(header, header_len),
        reqSlice(payload, payload_len),
        reqSlice(key, key_len),
    ) catch |err| {
        setErr(out_err, if (err == error.OutOfMemory) ZCRYPTO_ERR_OUT_OF_MEMORY else ZCRYPTO_ERR_CRYPTO_FAILED);
        return null_bytes;
    };
    return fromOwnedSlice(tok);
}

export fn zcrypto_jws_verify(
    token: ?[*]const u8,
    token_len: usize,
    key: ?[*]const u8,
    key_len: usize,
) callconv(.c) ZCryptoJwsVerified {
    const verified = zcrypto.jws.verify(
        alloc,
        reqSlice(token, token_len),
        reqSlice(key, key_len),
    ) catch |err| {
        const code: u32 = switch (err) {
            error.OutOfMemory => ZCRYPTO_ERR_OUT_OF_MEMORY,
            else => ZCRYPTO_ERR_INVALID_TOKEN,
        };
        return .{ .header = null_bytes, .payload = null_bytes, .err_code = code };
    };
    return .{
        .header = fromOwnedSlice(verified.header_json),
        .payload = fromOwnedSlice(verified.payload_json),
        .err_code = ZCRYPTO_ERR_OK,
    };
}
