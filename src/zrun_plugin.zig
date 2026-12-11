//! z-run Plugin C-ABI v1 adapter for `z-crypto`.
//!
//! Exports `zrun_plugin_crypto_init(engine)` so any host linked against
//! `libzrun-core.a` can link `libzcrypto.a` and expose `Crypto`:
//!   - `Crypto.hash.{sha256, sha512, blake3}` (returns lowercase hex string)
//!   - `Crypto.hmac.{sha256, sha512}` (returns lowercase hex string)
//!   - `Crypto.base32.{encode, decode}`
//!   - `Crypto.jws.{sign, verify}`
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
extern fn zrun_string_slice(v: ZRunValue, out_len: *usize) callconv(.c) ?[*]const u8;
extern fn zrun_new_string(engine: *ZRunEngine, ptr: [*]const u8, len: usize) callconv(.c) ZRunValue;
extern fn zrun_new_object(engine: *ZRunEngine) callconv(.c) ZRunValue;
extern fn zrun_set_prop(engine: *ZRunEngine, obj: ZRunValue, key_ptr: [*]const u8, key_len: usize, val: ZRunValue) callconv(.c) c_int;
extern fn zrun_throw_type_error(engine: *ZRunEngine, msg_ptr: [*]const u8, msg_len: usize) callconv(.c) ZRunValue;
extern fn zrun_throw_error(engine: *ZRunEngine, msg_ptr: [*]const u8, msg_len: usize) callconv(.c) ZRunValue;

inline fn asString(v: ZRunValue) ?[]const u8 {
    var len: usize = 0;
    const ptr = zrun_string_slice(v, &len) orelse return null;
    return ptr[0..len];
}

fn toHexString(engine: *ZRunEngine, comptime N: usize, digest: [N]u8) ZRunValue {
    const hex_chars = "0123456789abcdef";
    var hex: [N * 2]u8 = undefined;
    for (digest, 0..) |b, i| {
        hex[i * 2] = hex_chars[b >> 4];
        hex[i * 2 + 1] = hex_chars[b & 0x0f];
    }
    return zrun_new_string(engine, &hex, hex.len);
}

fn sha256Fn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const input = if (argc > 0) asString(args[0]) orelse return zrun_throw_type_error(engine, "sha256: expected string", 23) else return zrun_throw_type_error(engine, "sha256: expected string", 23);
    return toHexString(engine, 32, zcrypto.hash.sha256(input));
}

fn sha512Fn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const input = if (argc > 0) asString(args[0]) orelse return zrun_throw_type_error(engine, "sha512: expected string", 23) else return zrun_throw_type_error(engine, "sha512: expected string", 23);
    return toHexString(engine, 64, zcrypto.hash.sha512(input));
}

fn blake3Fn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const input = if (argc > 0) asString(args[0]) orelse return zrun_throw_type_error(engine, "blake3: expected string", 23) else return zrun_throw_type_error(engine, "blake3: expected string", 23);
    return toHexString(engine, 32, zcrypto.hash.blake3(input));
}

fn hmacSha256Fn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    if (argc < 2) return zrun_throw_type_error(engine, "hmac.sha256: expected (key, data)", 33);
    const key = asString(args[0]) orelse return zrun_throw_type_error(engine, "hmac.sha256: expected string key", 32);
    const data = asString(args[1]) orelse return zrun_throw_type_error(engine, "hmac.sha256: expected string data", 33);
    return toHexString(engine, 32, zcrypto.hmac.hmacSha256(key, data));
}

fn hmacSha512Fn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    if (argc < 2) return zrun_throw_type_error(engine, "hmac.sha512: expected (key, data)", 33);
    const key = asString(args[0]) orelse return zrun_throw_type_error(engine, "hmac.sha512: expected string key", 32);
    const data = asString(args[1]) orelse return zrun_throw_type_error(engine, "hmac.sha512: expected string data", 33);
    return toHexString(engine, 64, zcrypto.hmac.hmacSha512(key, data));
}

fn base32EncodeFn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const input = if (argc > 0) asString(args[0]) orelse return zrun_throw_type_error(engine, "base32.encode: expected string", 30) else return zrun_throw_type_error(engine, "base32.encode: expected string", 30);
    const gpa = std.heap.smp_allocator;
    const out = zcrypto.base32.encodeAlloc(gpa, input) catch return zrun_throw_error(engine, "base32.encode: error", 20);
    defer gpa.free(out);
    return zrun_new_string(engine, out.ptr, out.len);
}

fn base32DecodeFn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    const input = if (argc > 0) asString(args[0]) orelse return zrun_throw_type_error(engine, "base32.decode: expected string", 30) else return zrun_throw_type_error(engine, "base32.decode: expected string", 30);
    const gpa = std.heap.smp_allocator;
    const out = zcrypto.base32.decodeAlloc(gpa, input) catch return zrun_throw_error(engine, "base32.decode: invalid base32", 29);
    defer gpa.free(out);
    return zrun_new_string(engine, out.ptr, out.len);
}

fn jwsSignFn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    if (argc < 2) return zrun_throw_type_error(engine, "jws.sign: expected (payloadJson, secret)", 40);
    const payload = asString(args[0]) orelse return zrun_throw_type_error(engine, "jws.sign: expected string payload", 33);
    const secret = asString(args[1]) orelse return zrun_throw_type_error(engine, "jws.sign: expected string secret", 32);
    const gpa = std.heap.smp_allocator;
    const tok = zcrypto.jws.sign(gpa, "{\"alg\":\"HS256\",\"typ\":\"JWT\"}", payload, secret) catch {
        return zrun_throw_error(engine, "jws.sign: error", 15);
    };
    defer gpa.free(tok);
    return zrun_new_string(engine, tok.ptr, tok.len);
}

fn jwsVerifyFn(engine: *ZRunEngine, _: ?*anyopaque, _: ZRunValue, args: [*]const ZRunValue, argc: usize) callconv(.c) ZRunValue {
    if (argc < 2) return zrun_throw_type_error(engine, "jws.verify: expected (token, secret)", 36);
    const token = asString(args[0]) orelse return zrun_throw_type_error(engine, "jws.verify: expected string token", 33);
    const secret = asString(args[1]) orelse return zrun_throw_type_error(engine, "jws.verify: expected string secret", 34);
    const gpa = std.heap.smp_allocator;
    const verified = zcrypto.jws.verify(gpa, token, secret) catch {
        return zrun_throw_error(engine, "jws.verify: invalid signature", 29);
    };
    defer verified.deinit(gpa);
    return zrun_new_string(engine, verified.payload_json.ptr, verified.payload_json.len);
}

/// Plugin entry point: registers `globalThis.Crypto` on `engine`.
pub export fn zrun_plugin_crypto_init(engine: *ZRunEngine) callconv(.c) c_int {
    if (zrun_abi_version() != 1) return -1;

    const crypto_obj = zrun_new_object(engine);

    const hash_obj = zrun_new_object(engine);
    _ = zrun_set_prop(engine, hash_obj, "sha256", 6, zrun_new_function(engine, "sha256", 6, 1, sha256Fn, null));
    _ = zrun_set_prop(engine, hash_obj, "sha512", 6, zrun_new_function(engine, "sha512", 6, 1, sha512Fn, null));
    _ = zrun_set_prop(engine, hash_obj, "blake3", 6, zrun_new_function(engine, "blake3", 6, 1, blake3Fn, null));
    _ = zrun_set_prop(engine, crypto_obj, "hash", 4, hash_obj);

    const hmac_obj = zrun_new_object(engine);
    _ = zrun_set_prop(engine, hmac_obj, "sha256", 6, zrun_new_function(engine, "sha256", 6, 2, hmacSha256Fn, null));
    _ = zrun_set_prop(engine, hmac_obj, "sha512", 6, zrun_new_function(engine, "sha512", 6, 2, hmacSha512Fn, null));
    _ = zrun_set_prop(engine, crypto_obj, "hmac", 4, hmac_obj);

    const b32_obj = zrun_new_object(engine);
    _ = zrun_set_prop(engine, b32_obj, "encode", 6, zrun_new_function(engine, "encode", 6, 1, base32EncodeFn, null));
    _ = zrun_set_prop(engine, b32_obj, "decode", 6, zrun_new_function(engine, "decode", 6, 1, base32DecodeFn, null));
    _ = zrun_set_prop(engine, crypto_obj, "base32", 6, b32_obj);

    const jws_obj = zrun_new_object(engine);
    _ = zrun_set_prop(engine, jws_obj, "sign", 4, zrun_new_function(engine, "sign", 4, 2, jwsSignFn, null));
    _ = zrun_set_prop(engine, jws_obj, "verify", 6, zrun_new_function(engine, "verify", 6, 2, jwsVerifyFn, null));
    _ = zrun_set_prop(engine, crypto_obj, "jws", 3, jws_obj);

    return zrun_define_global(engine, "Crypto", 6, crypto_obj);
}
