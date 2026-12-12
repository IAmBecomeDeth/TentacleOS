#!/usr/bin/env python3
# Wrap a compiled app.elf into a signed .hb bundle (HighBoy App).
# Layout (little-endian): 40-byte header, the raw ELF, then a 64-byte Ed25519
# signature over (header || elf).
#   0  magic "HBAP"     4
#   4  format_ver u16   (=2, signed)
#   6  flags u16
#   8  abi_major u16
#  10  abi_minor u16
#  12  caps u32          (tos_cap_t bitmask the app requests)
#  16  name[16]          null-padded
#  32  elf_len u32
#  36  reserved u32
#  40  elf bytes...
#  40+elf_len  signature[64]
import argparse
import ctypes
import ctypes.util
import struct


def _sign_ed25519(seed: bytes, body: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError(f"Ed25519 seed must be 32 bytes, got {len(seed)}")
    try:
        import nacl.signing

        sig = nacl.signing.SigningKey(seed).sign(body).signature
    except ModuleNotFoundError:
        lib = None
        for candidate in (
            ctypes.util.find_library("sodium"),
            "libsodium.so.23",
            "libsodium.so.26",
            "libsodium.dylib",
            "libsodium.so",
        ):
            if not candidate:
                continue
            try:
                lib = ctypes.CDLL(candidate)
                break
            except OSError:
                continue
        if lib is None:
            raise RuntimeError(
                "Ed25519 signing requires either PyNaCl ('nacl.signing') or libsodium"
            )
        if lib.sodium_init() < 0:
            raise RuntimeError("sodium_init() failed")
        lib.crypto_sign_seed_keypair.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        lib.crypto_sign_seed_keypair.restype = ctypes.c_int
        lib.crypto_sign_detached.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_ulonglong),
            ctypes.c_void_p,
            ctypes.c_ulonglong,
            ctypes.c_void_p,
        ]
        lib.crypto_sign_detached.restype = ctypes.c_int

        pk = ctypes.create_string_buffer(32)
        sk = ctypes.create_string_buffer(64)
        if lib.crypto_sign_seed_keypair(pk, sk, seed) != 0:
            raise RuntimeError("crypto_sign_seed_keypair() failed")
        sig_buf = ctypes.create_string_buffer(64)
        sig_len = ctypes.c_ulonglong(0)
        if lib.crypto_sign_detached(sig_buf, ctypes.byref(sig_len), body, len(body), sk) != 0:
            raise RuntimeError("crypto_sign_detached() failed")
        sig = sig_buf.raw[: sig_len.value]
    assert len(sig) == 64
    return sig


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("elf")
    ap.add_argument("out")
    ap.add_argument("--sign", required=True, help="Ed25519 private-seed file")
    ap.add_argument("--name", default="app")
    ap.add_argument("--caps", default="0")
    ap.add_argument("--abi-major", type=int, default=1)
    ap.add_argument("--abi-minor", type=int, default=1)
    a = ap.parse_args()

    elf = open(a.elf, "rb").read()
    name = a.name.encode()[:15].ljust(16, b"\0")
    hdr = (
        b"HBAP"
        + struct.pack("<HHHHI", 2, 0, a.abi_major, a.abi_minor, int(a.caps, 0))
        + name
        + struct.pack("<II", len(elf), 0)
    )
    assert len(hdr) == 40, len(hdr)

    body = hdr + elf
    sig = _sign_ed25519(open(a.sign, "rb").read(), body)
    open(a.out, "wb").write(body + sig)
    print(
        f"wrote {a.out}: 40 + elf {len(elf)} + sig 64 = {len(body)+64} bytes, "
        f"caps={int(a.caps,0):#x}, signed"
    )


if __name__ == "__main__":
    main()
