//! z-run Plugin C-ABI adapter for `z-crypto` (100% parity with z-interpreter).
//!
//! Exports `zrun_plugin_crypto_init(engine)` so any host linked against
//! `libzrun-core.a` or `libzrun-core.so` can link `libzcrypto.a` / `libzcrypto.so`
//! and expose the complete `Crypto` global (plus `os.crypto` alias):
//!   - `Crypto.uuid`: `v4()`, `v7()`
//!   - `Crypto.random`: `bytes(length)`, `int(min, max)`, `string(length[, alphabet])`
//!   - `Crypto.hash`: `sha256(data)`, `sha512(data)`, `blake3(data)`
//!   - `Crypto.hmac`: `sha256(key, data)`, `sha512(key, data)`
//!   - `Crypto.aead`: `encrypt(key, plaintext[, aad])`, `decrypt(key, blob[, aad])`
//!   - `Crypto.password`: `hash(password)`, `verify(hash, password)`
//!   - `Crypto.base32`: `encode(data)`, `decode(encoded)`
//!   - `Crypto.totp`: `hotp`, `totp`, `totpNow`, `verifyTotp`
//!   - `Crypto.jws`: `sign(headerJson, payloadJson, key)`, `verify(token, key)`
const std = @import("std");
const zcrypto = @import("zcrypto.zig");

pub const ZRunEngine = opaque {};
pub const ZRunValue = u64;
pub const ZRunNativeFn = *const fn (
    engine: *ZRunEngine,
    user_ctx: ?*anyopaque,
    this_val: ZRunValue,
    args: [*]const ZRunValue,
    argc: usize,
) callconv(.c) ZRunValue;

extern fn zrun_abi_version() callconv(.c) u32;
extern fn zrun_new_function(engine: *ZRunEngine, name_ptr: [*]const u8, name_len: usize, arity: u16, fn_ptr: ZRunNativeFn, user_ctx: ?*anyopaque) callconv(.c) ZRunValue;
extern fn zrun_define_global(engine: *ZRunEngine, name_ptr: [*]const u8, name_len: usize, val: ZRunValue) callconv(.c) c_int;
extern fn zrun_get_global(engine: *ZRunEngine, name_ptr: [*]const u8, name_len: usize) callconv(.c) ZRunValue;
extern fn zrun_val_undefined() callconv(.c) ZRunValue;
extern fn zrun_val_bool(b: bool) callconv(.c) ZRunValue;
extern fn zrun_val_number(n: f64) callconv(.c) ZRunValue;
extern fn zrun_val_is_undefined(v: ZRunValue) callconv(.c) bool;
extern fn zrun_val_is_number(v: ZRunValue) callconv(.c) bool;
extern fn zrun_val_as_number(v: ZRunValue) callconv(.c) f64;
extern fn zrun_val_is_string(v: ZRunValue) callconv(.c) bool;
extern fn zrun_val_is_object(v: ZRunValue) callconv(.c) bool;
extern fn zrun_string_slice(v: ZRunValue, out_len: *usize) callconv(.c) ?[*]const u8;
extern fn zrun_new_string(engine: *ZRunEngine, ptr: [*]const u8, len: usize) callconv(.c) ZRunValue;
extern fn zrun_uint8array_slice(engine: *ZRunEngine, v: ZRunValue, out_len: *usize) callconv(.c) ?[*]u8;
extern fn zrun_new_uint8array(engine: *ZRunEngine, len: usize, out_ptr: *?[*]u8) callconv(.c) ZRunValue;
extern fn zrun_new_object(engine: *ZRunEngine) callconv(.c) ZRunValue;
extern fn zrun_set_prop(engine: *ZRunEngine, obj: ZRunValue, key_ptr: [*]const u8, key_len: usize, val: ZRunValue) callconv(.c) c_int;
extern fn zrun_throw_type_error(engine: *ZRunEngine, msg_ptr: [*]const u8, msg_len: usize) callconv(.c) ZRunValue;
extern fn zrun_throw_range_error(engine: *ZRunEngine, msg_ptr: [*]const u8, msg_len: usize) callconv(.c) ZRunValue;
extern fn zrun_throw_error(engine: *ZRunEngine, msg_ptr: [*]const u8, msg_len: usize) callconv(.c) ZRunValue;

var plugin_io_threaded: std.Io.Threaded = .init_single_threaded;

inline fn pluginIo() std.Io {
    return plugin_io_threaded.io();
}

inline fn argAt(args: [*]const ZRunValue, argc: usize, i: usize) ZRunValue {
    return if (i < argc) args[i] else zrun_val_undefined();
}

inline fn throwType(engine: *ZRunEngine, msg: []const u8) ZRunValue {
    return zrun_throw_type_error(engine, msg.ptr, msg.len);
}

inline fn throwRange(engine: *ZRunEngine, msg: []const u8) ZRunValue {
    return zrun_throw_range_error(engine, msg.ptr, msg.len);
}

inline fn throwErr(engine: *ZRunEngine, msg: []const u8) ZRunValue {
    return zrun_throw_error(engine, msg.ptr, msg.len);
}

fn coerceBytes(engine: *ZRunEngine, v: ZRunValue) ?[]const u8 {
    if (zrun_val_is_string(v)) {
        var len: usize = 0;
        const ptr = zrun_string_slice(v, &len) orelse return null;
        return ptr[0..len];
    }
    var len: usize = 0;
    const ptr = zrun_uint8array_slice(engine, v, &len) orelse return null;
    return ptr[0..len];
}

fn requireInteger(engine: *ZRunEngine, v: ZRunValue) ?i64 {
    if (!zrun_val_is_number(v)) {
        _ = throwType(engine, "expected a number");
        return null;
    }
    const n = zrun_val_as_number(v);
    if (!std.math.isFinite(n) or n != @trunc(n)) {
        _ = throwType(engine, "expected an integer");
        return null;
    }
    return @intFromFloat(n);
}

fn requireUnsignedInt(engine: *ZRunEngine, v: ZRunValue, comptime T: type) ?T {
    const n = requireInteger(engine, v) orelse return null;
    if (n < 0) {
        _ = throwRange(engine, "value must be >= 0");
        return null;
    }
    return @intCast(n);
}

fn requireDigits(engine: *ZRunEngine, v: ZRunValue) ?u8 {
    const n = requireInteger(engine, v) orelse return null;
    if (n < 1 or n > 9) {
        _ = throwRange(engine, "digits must be between 1 and 9");
        return null;
    }
    return @intCast(n);
}

fn bytesToUint8Array(engine: *ZRunEngine, bytes: []const u8) ZRunValue {
    var out_ptr: ?[*]u8 = null;
    const ta = zrun_new_uint8array(engine, bytes.len, &out_ptr);
    if (bytes.len > 0) {
        const dst = out_ptr orelse return zrun_val_undefined();
        @memcpy(dst[0..bytes.len], bytes);
    }
    return ta;
}

// ---------------------------------------------------------------------------
// Crypto.uuid (RFC 9562 v4 & v7)
// ---------------------------------------------------------------------------

fn formatUuid(bytes: [16]u8, out: *[36]u8) []const u8 {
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
    return out[0..36];
}

fn uuidV4Fn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, _: [*]const ZRunValue, _: usize) callconv(.c) ZRunValue {
    const source: std.Random.IoSource = .{ .io = pluginIo() };
    var bytes: [16]u8 = undefined;
    source.interface().bytes(&bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    var buf: [36]u8 = undefined;
    const s = formatUuid(bytes, &buf);
    return zrun_new_string(engine, s.ptr, s.len);
}

fn uuidV7Fn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, _: [*]const ZRunValue, _: usize) callconv(.c) ZRunValue {
    const io = pluginIo();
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

    var buf: [36]u8 = undefined;
    const s = formatUuid(bytes, &buf);
    return zrun_new_string(engine, s.ptr, s.len);
}

// ---------------------------------------------------------------------------
// Crypto.random
// ---------------------------------------------------------------------------

fn randomBytesFn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const len = requireUnsignedInt(engine, argAt(args, argc, 0), usize) orelse return zrun_val_undefined();
    var out_ptr: ?[*]u8 = null;
    const ta = zrun_new_uint8array(engine, len, &out_ptr);
    if (len > 0) {
        const dst = out_ptr orelse return zrun_val_undefined();
        const source: std.Random.IoSource = .{ .io = pluginIo() };
        source.interface().bytes(dst[0..len]);
    }
    return ta;
}

fn randomIntFn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const min = requireInteger(engine, argAt(args, argc, 0)) orelse return zrun_val_undefined();
    const max = requireInteger(engine, argAt(args, argc, 1)) orelse return zrun_val_undefined();
    if (min > max) return throwRange(engine, "min must be <= max");
    const source: std.Random.IoSource = .{ .io = pluginIo() };
    const n = source.interface().intRangeAtMost(i64, min, max);
    return zrun_val_number(@floatFromInt(n));
}

fn randomStringFn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const len = requireUnsignedInt(engine, argAt(args, argc, 0), usize) orelse return zrun_val_undefined();
    const alpha_val = argAt(args, argc, 1);
    const alphabet: ?[]const u8 = if (zrun_val_is_undefined(alpha_val))
        null
    else
        coerceBytes(engine, alpha_val) orelse return zrun_val_undefined();

    const gpa = std.heap.smp_allocator;
    const s = zcrypto.random.randomString(gpa, pluginIo(), len, alphabet) catch {
        return throwErr(engine, "randomString failed");
    };
    defer gpa.free(s);
    return zrun_new_string(engine, s.ptr, s.len);
}

// ---------------------------------------------------------------------------
// Crypto.hash
// ---------------------------------------------------------------------------

fn sha256Fn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const data = coerceBytes(engine, argAt(args, argc, 0)) orelse return zrun_val_undefined();
    const digest = zcrypto.hash.sha256(data);
    return bytesToUint8Array(engine, &digest);
}

fn sha512Fn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const data = coerceBytes(engine, argAt(args, argc, 0)) orelse return zrun_val_undefined();
    const digest = zcrypto.hash.sha512(data);
    return bytesToUint8Array(engine, &digest);
}

fn blake3Fn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const data = coerceBytes(engine, argAt(args, argc, 0)) orelse return zrun_val_undefined();
    const digest = zcrypto.hash.blake3(data);
    return bytesToUint8Array(engine, &digest);
}

// ---------------------------------------------------------------------------
// Crypto.hmac
// ---------------------------------------------------------------------------

fn hmacSha256Fn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const key = coerceBytes(engine, argAt(args, argc, 0)) orelse return zrun_val_undefined();
    const data = coerceBytes(engine, argAt(args, argc, 1)) orelse return zrun_val_undefined();
    const mac = zcrypto.hmac.hmacSha256(key, data);
    return bytesToUint8Array(engine, &mac);
}

fn hmacSha512Fn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const key = coerceBytes(engine, argAt(args, argc, 0)) orelse return zrun_val_undefined();
    const data = coerceBytes(engine, argAt(args, argc, 1)) orelse return zrun_val_undefined();
    const mac = zcrypto.hmac.hmacSha512(key, data);
    return bytesToUint8Array(engine, &mac);
}

// ---------------------------------------------------------------------------
// Crypto.aead
// ---------------------------------------------------------------------------

fn coerceAeadKey(engine: *ZRunEngine, v: ZRunValue) ?[zcrypto.aead.key_length]u8 {
    const key_bytes = coerceBytes(engine, v) orelse return null;
    if (key_bytes.len != zcrypto.aead.key_length) {
        _ = throwRange(engine, "key must be 32 bytes");
        return null;
    }
    var key: [zcrypto.aead.key_length]u8 = undefined;
    @memcpy(&key, key_bytes);
    return key;
}

fn aeadEncryptFn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const key = coerceAeadKey(engine, argAt(args, argc, 0)) orelse return zrun_val_undefined();
    const plaintext = coerceBytes(engine, argAt(args, argc, 1)) orelse return zrun_val_undefined();
    const aad_val = argAt(args, argc, 2);
    const aad: []const u8 = if (zrun_val_is_undefined(aad_val)) "" else coerceBytes(engine, aad_val) orelse return zrun_val_undefined();

    const gpa = std.heap.smp_allocator;
    const blob = zcrypto.aead.encrypt(gpa, pluginIo(), key, plaintext, aad) catch {
        return throwErr(engine, "AEAD encryption failed");
    };
    defer gpa.free(blob);
    return bytesToUint8Array(engine, blob);
}

fn aeadDecryptFn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const key = coerceAeadKey(engine, argAt(args, argc, 0)) orelse return zrun_val_undefined();
    const blob = coerceBytes(engine, argAt(args, argc, 1)) orelse return zrun_val_undefined();
    const aad_val = argAt(args, argc, 2);
    const aad: []const u8 = if (zrun_val_is_undefined(aad_val)) "" else coerceBytes(engine, aad_val) orelse return zrun_val_undefined();

    const gpa = std.heap.smp_allocator;
    const plaintext = zcrypto.aead.decrypt(gpa, key, blob, aad) catch {
        return throwErr(engine, "AEAD decryption failed");
    };
    defer gpa.free(plaintext);
    return bytesToUint8Array(engine, plaintext);
}

// ---------------------------------------------------------------------------
// Crypto.password
// ---------------------------------------------------------------------------

fn passwordHashFn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const password = coerceBytes(engine, argAt(args, argc, 0)) orelse return zrun_val_undefined();
    const gpa = std.heap.smp_allocator;
    const phc = zcrypto.password.hash(gpa, pluginIo(), password) catch {
        return throwErr(engine, "password hashing failed");
    };
    defer gpa.free(phc);
    return zrun_new_string(engine, phc.ptr, phc.len);
}

fn passwordVerifyFn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const phc_str = coerceBytes(engine, argAt(args, argc, 0)) orelse return zrun_val_undefined();
    const password = coerceBytes(engine, argAt(args, argc, 1)) orelse return zrun_val_undefined();
    const gpa = std.heap.smp_allocator;
    const ok = zcrypto.password.verify(gpa, pluginIo(), phc_str, password) catch {
        return throwErr(engine, "password verification failed");
    };
    return zrun_val_bool(ok);
}

// ---------------------------------------------------------------------------
// Crypto.base32
// ---------------------------------------------------------------------------

fn base32EncodeFn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const data = coerceBytes(engine, argAt(args, argc, 0)) orelse return zrun_val_undefined();
    const gpa = std.heap.smp_allocator;
    const out = zcrypto.base32.encodeAlloc(gpa, data) catch return throwErr(engine, "base32 encode failed");
    defer gpa.free(out);
    return zrun_new_string(engine, out.ptr, out.len);
}

fn base32DecodeFn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const encoded = coerceBytes(engine, argAt(args, argc, 0)) orelse return zrun_val_undefined();
    const gpa = std.heap.smp_allocator;
    const out = zcrypto.base32.decodeAlloc(gpa, encoded) catch return throwErr(engine, "base32 decode failed");
    defer gpa.free(out);
    return bytesToUint8Array(engine, out);
}

// ---------------------------------------------------------------------------
// Crypto.totp
// ---------------------------------------------------------------------------

fn totpHotpFn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const secret = coerceBytes(engine, argAt(args, argc, 0)) orelse return zrun_val_undefined();
    const counter = requireUnsignedInt(engine, argAt(args, argc, 1), u64) orelse return zrun_val_undefined();
    const digits = requireDigits(engine, argAt(args, argc, 2)) orelse return zrun_val_undefined();
    var buf: [9]u8 = undefined;
    const code = zcrypto.totp.hotp(secret, counter, digits, &buf) catch {
        return throwRange(engine, "HOTP generation failed");
    };
    return zrun_new_string(engine, code.ptr, code.len);
}

fn totpTotpFn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const secret = coerceBytes(engine, argAt(args, argc, 0)) orelse return zrun_val_undefined();
    const unix_time = requireInteger(engine, argAt(args, argc, 1)) orelse return zrun_val_undefined();
    const step = requireUnsignedInt(engine, argAt(args, argc, 2), u64) orelse return zrun_val_undefined();
    const digits = requireDigits(engine, argAt(args, argc, 3)) orelse return zrun_val_undefined();
    var buf: [9]u8 = undefined;
    const code = zcrypto.totp.totp(secret, unix_time, step, digits, &buf) catch {
        return throwRange(engine, "TOTP generation failed");
    };
    return zrun_new_string(engine, code.ptr, code.len);
}

fn totpTotpNowFn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const secret = coerceBytes(engine, argAt(args, argc, 0)) orelse return zrun_val_undefined();
    const step = requireUnsignedInt(engine, argAt(args, argc, 1), u64) orelse return zrun_val_undefined();
    const digits = requireDigits(engine, argAt(args, argc, 2)) orelse return zrun_val_undefined();
    var buf: [9]u8 = undefined;
    const code = zcrypto.totp.totpNow(secret, pluginIo(), step, digits, &buf) catch {
        return throwRange(engine, "TOTP generation failed");
    };
    return zrun_new_string(engine, code.ptr, code.len);
}

fn totpVerifyFn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const secret = coerceBytes(engine, argAt(args, argc, 0)) orelse return zrun_val_undefined();
    const code = coerceBytes(engine, argAt(args, argc, 1)) orelse return zrun_val_undefined();
    const unix_time = requireInteger(engine, argAt(args, argc, 2)) orelse return zrun_val_undefined();
    const step = requireUnsignedInt(engine, argAt(args, argc, 3), u64) orelse return zrun_val_undefined();
    const digits = requireDigits(engine, argAt(args, argc, 4)) orelse return zrun_val_undefined();
    const window = requireUnsignedInt(engine, argAt(args, argc, 5), u32) orelse return zrun_val_undefined();
    const ok = zcrypto.totp.verifyTotp(secret, code, unix_time, step, digits, window) catch {
        return throwRange(engine, "TOTP verification failed");
    };
    return zrun_val_bool(ok);
}

// ---------------------------------------------------------------------------
// Crypto.jws
// ---------------------------------------------------------------------------

fn jwsSignFn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const header_json = coerceBytes(engine, argAt(args, argc, 0)) orelse return zrun_val_undefined();
    const payload_json = coerceBytes(engine, argAt(args, argc, 1)) orelse return zrun_val_undefined();
    const key = coerceBytes(engine, argAt(args, argc, 2)) orelse return zrun_val_undefined();
    const gpa = std.heap.smp_allocator;
    const tok = zcrypto.jws.sign(gpa, header_json, payload_json, key) catch {
        return throwErr(engine, "JWS signing failed");
    };
    defer gpa.free(tok);
    return zrun_new_string(engine, tok.ptr, tok.len);
}

fn jwsVerifyFn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const token = coerceBytes(engine, argAt(args, argc, 0)) orelse return zrun_val_undefined();
    const key = coerceBytes(engine, argAt(args, argc, 1)) orelse return zrun_val_undefined();
    const gpa = std.heap.smp_allocator;
    const verified = zcrypto.jws.verify(gpa, token, key) catch {
        return throwErr(engine, "JWS verification failed");
    };
    defer verified.deinit(gpa);

    const res = zrun_new_object(engine);
    _ = zrun_set_prop(engine, res, "header", 6, zrun_new_string(engine, verified.header_json.ptr, verified.header_json.len));
    _ = zrun_set_prop(engine, res, "payload", 7, zrun_new_string(engine, verified.payload_json.ptr, verified.payload_json.len));
    return res;
}

inline fn addFn(engine: *ZRunEngine, obj: ZRunValue, name: []const u8, arity: u16, func: ZRunNativeFn) void {
    const fn_val = zrun_new_function(engine, name.ptr, name.len, arity, func, null);
    _ = zrun_set_prop(engine, obj, name.ptr, name.len, fn_val);
}

/// Plugin entry point: registers `globalThis.Crypto` (and `os.crypto` if `os` exists).
pub export fn zrun_plugin_crypto_init(engine: *ZRunEngine) callconv(.c) c_int {
    if (zrun_abi_version() != 1) return -1;

    const crypto_obj = zrun_new_object(engine);

    const uuid_obj = zrun_new_object(engine);
    addFn(engine, uuid_obj, "v4", 0, uuidV4Fn);
    addFn(engine, uuid_obj, "v7", 0, uuidV7Fn);
    _ = zrun_set_prop(engine, crypto_obj, "uuid", 4, uuid_obj);

    const rand_obj = zrun_new_object(engine);
    addFn(engine, rand_obj, "bytes", 1, randomBytesFn);
    addFn(engine, rand_obj, "int", 2, randomIntFn);
    addFn(engine, rand_obj, "string", 2, randomStringFn);
    _ = zrun_set_prop(engine, crypto_obj, "random", 6, rand_obj);

    const hash_obj = zrun_new_object(engine);
    addFn(engine, hash_obj, "sha256", 1, sha256Fn);
    addFn(engine, hash_obj, "sha512", 1, sha512Fn);
    addFn(engine, hash_obj, "blake3", 1, blake3Fn);
    _ = zrun_set_prop(engine, crypto_obj, "hash", 4, hash_obj);

    const hmac_obj = zrun_new_object(engine);
    addFn(engine, hmac_obj, "sha256", 2, hmacSha256Fn);
    addFn(engine, hmac_obj, "sha512", 2, hmacSha512Fn);
    _ = zrun_set_prop(engine, crypto_obj, "hmac", 4, hmac_obj);

    const aead_obj = zrun_new_object(engine);
    addFn(engine, aead_obj, "encrypt", 3, aeadEncryptFn);
    addFn(engine, aead_obj, "decrypt", 3, aeadDecryptFn);
    _ = zrun_set_prop(engine, crypto_obj, "aead", 4, aead_obj);

    const pass_obj = zrun_new_object(engine);
    addFn(engine, pass_obj, "hash", 1, passwordHashFn);
    addFn(engine, pass_obj, "verify", 2, passwordVerifyFn);
    _ = zrun_set_prop(engine, crypto_obj, "password", 8, pass_obj);

    const b32_obj = zrun_new_object(engine);
    addFn(engine, b32_obj, "encode", 1, base32EncodeFn);
    addFn(engine, b32_obj, "decode", 1, base32DecodeFn);
    _ = zrun_set_prop(engine, crypto_obj, "base32", 6, b32_obj);

    const totp_obj = zrun_new_object(engine);
    addFn(engine, totp_obj, "hotp", 3, totpHotpFn);
    addFn(engine, totp_obj, "totp", 4, totpTotpFn);
    addFn(engine, totp_obj, "totpNow", 3, totpTotpNowFn);
    addFn(engine, totp_obj, "verifyTotp", 6, totpVerifyFn);
    _ = zrun_set_prop(engine, crypto_obj, "totp", 4, totp_obj);

    const jws_obj = zrun_new_object(engine);
    addFn(engine, jws_obj, "sign", 3, jwsSignFn);
    addFn(engine, jws_obj, "verify", 2, jwsVerifyFn);
    _ = zrun_set_prop(engine, crypto_obj, "jws", 3, jws_obj);

    if (zrun_define_global(engine, "Crypto", 6, crypto_obj) != 0) return -1;

    const os_val = zrun_get_global(engine, "os", 2);
    if (zrun_val_is_object(os_val)) {
        _ = zrun_set_prop(engine, os_val, "crypto", 6, crypto_obj);
    }
    return 0;
}
