#!/usr/bin/env python3
import argparse, base64, codecs

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def b58decode(data: bytes) -> bytes:
    s = data.strip()
    num = 0
    for ch in s:
        idx = B58.find(chr(ch))
        if idx < 0: raise ValueError()
        num = num * 58 + idx
    out = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    return b"\x00" * (len(s) - len(s.lstrip(b"1"))) + out

def rot47(text: str) -> str:
    return "".join(chr(33 + ((ord(c) - 33 + 47) % 94)) if 33 <= ord(c) <= 126 else c for c in text)

def bit_shl(hex_str: str, bits: int = 1) -> str:
    raw = bytearray(bytes.fromhex("".join(hex_str.split())))
    return bytes((b << bits) & 0xFF for b in raw).decode("utf-8", errors="replace")

def magic_unpeel(payload: str):
    data, trace = payload.strip().encode(), []
    decs = [("Base32", base64.b32decode), ("Base64", base64.b64decode),
            ("ASCII85", base64.a85decode), ("Base85", base64.b85decode),
            ("Hex", lambda b: bytes.fromhex("".join(b.decode().split()))), ("Base58", b58decode)]
    for step in range(1, 25):
        for name, fn in decs:
            try:
                res = fn(data)
                txt = res.decode()
                if txt and txt.isprintable() and res != data and len(res) < len(data):
                    data = res; trace.append(f"[{step:02d}] {name} -> {txt[:60]}"); break
            except Exception: continue
        else: break
    return data.decode("utf-8", errors="replace"), trace

p = argparse.ArgumentParser()
p.add_argument("input")
p.add_argument("--rot13", action="store_true")
p.add_argument("--rot47", action="store_true")
p.add_argument("--shl", type=int, default=0)
args = p.parse_args()

cur = bit_shl(args.input, args.shl) if args.shl else args.input
if args.rot47: cur = rot47(cur)
if args.rot13: cur = codecs.decode(cur, "rot_13")
cur, tr = magic_unpeel(cur)
for t in tr: print(t)
print("\nFINAL:", cur)
