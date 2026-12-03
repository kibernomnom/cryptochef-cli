#!/usr/bin/env python3
"""CryptoChef CLI: layered base decoding, classic ciphers and bit operations (stdlib only)."""
import argparse
import base64
import codecs
import re
import string
import sys
from itertools import cycle

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B62 = string.digits + string.ascii_uppercase + string.ascii_lowercase
B91 = string.ascii_uppercase + string.ascii_lowercase + string.digits + '!#$%&()*+,./:;<=>?@[]^_`{|}~"'
MAX_INPUT = 1_000_000
MAX_BIGINT_INPUT = 4096  # Base58/62 conversion is quadratic
MAX_NODES = 2000
MAX_DEPTH = 60

WORDS = frozenset(
    "a all an and are as at be boss bits but by can cipher code cracker crypto decode encode flag for from "
    "god good have hello i in is it key like logic arithmetic love luv make me my not of on one or "
    "real rot rotate secret shift shifts spin that the this to vigenere was we well what with you your".split()
)
KEY_WORDS = (
    "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima mike november oscar "
    "papa quebec romeo sierra tango uniform victor whiskey xray yankee zulu key secret password "
    "cipher crypto lemon flag hack hacker thm tryhackme vigenere admin root dragon monkey shadow"
).split()
ENGLISH_FREQ = (8.17, 1.49, 2.78, 4.25, 12.70, 2.23, 2.02, 6.09, 6.97, 0.15, 0.77, 4.03, 2.41,
                6.75, 7.51, 1.93, 0.10, 5.99, 6.33, 9.06, 2.76, 0.98, 2.36, 0.15, 1.97, 0.07)
FLAG_RE = re.compile(r"THM\{[^{}]+\}")
KEY_HINT_RE = re.compile(r"\s*\(key:\s*([A-Za-z]+)\s*\)\s*$", re.IGNORECASE)


# --- decoders -----------------------------------------------------------------

def _compact(text: str) -> str:
    return "".join(text.split())


def _bigint_decode(text: str, alphabet: str) -> bytes:
    text = text.strip()
    if not text or len(text) > MAX_BIGINT_INPUT:
        raise ValueError("empty or too long")
    num = 0
    for ch in text:
        num = num * len(alphabet) + alphabet.index(ch)
    body = num.to_bytes((num.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(text) - len(text.lstrip(alphabet[0]))) + body


def d_binary(text: str) -> bytes:
    bits = _compact(text)
    if len(bits) % 8 or not re.fullmatch(r"[01]+", bits):
        raise ValueError("not 8-bit binary")
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def d_decimal(text: str) -> bytes:
    parts = text.split()
    if len(parts) < 2 or not all(p.isdigit() for p in parts):
        raise ValueError("not space-separated decimal")
    return bytes(int(p) for p in parts)  # ValueError above 255


def d_ascii85_wrapped(text: str) -> bytes:
    text = text.strip()
    if not (text.startswith("<~") and text.endswith("~>")):
        raise ValueError("no <~ ~> wrapper")
    return base64.a85decode(text, adobe=True)


def d_base16(text: str) -> bytes:
    return base64.b16decode(text.strip())


def d_hex(text: str) -> bytes:
    clean = re.sub(r"0x|\\x|[\s:,]", "", text)
    return bytes.fromhex(clean)


def d_base32(text: str) -> bytes:
    clean = _compact(text)
    return base64.b32decode(clean + "=" * (-len(clean) % 8))


def d_base64(text: str) -> bytes:
    clean = _compact(text)
    altchars = b"-_" if re.search(r"[-_]", clean) else None
    return base64.b64decode(clean + "=" * (-len(clean) % 4), altchars=altchars, validate=True)


def d_base91(text: str) -> bytes:
    out, value, queue, nbits = bytearray(), -1, 0, 0
    for ch in text.strip():
        digit = B91.index(ch)
        if value < 0:
            value = digit
            continue
        value += digit * 91
        queue |= value << nbits
        nbits += 13 if value & 8191 > 88 else 14
        while nbits > 7:
            out.append(queue & 255)
            queue >>= 8
            nbits -= 8
        value = -1
    if value >= 0:
        out.append((queue | value << nbits) & 255)
    return bytes(out)


# Ordered from the most restrictive alphabet to the most permissive one.
DECODERS = (
    ("Binary", d_binary),
    ("Decimal", d_decimal),
    ("ASCII85<~~>", d_ascii85_wrapped),
    ("Base16", d_base16),
    ("Hex", d_hex),
    ("Base32", d_base32),
    ("Base64", d_base64),
    ("ASCII85", lambda t: base64.a85decode(t.strip())),
    ("Base85", lambda t: base64.b85decode(t.strip())),
    ("Base58", lambda t: _bigint_decode(t, B58)),
    ("Base62", lambda t: _bigint_decode(t, B62)),
    ("Base91", d_base91),
)
DECODER_MAP = dict(DECODERS)
# Permissive alphabets "decode" almost any short word, so auto-detection needs a minimum length.
MIN_AUTO_LEN = {"Base32": 8, "ASCII85": 8, "Base85": 8, "Base58": 8, "Base62": 8, "Base91": 32}


def try_decode(fn, text: str):
    """Return the decoded string if it is non-empty printable text, else None."""
    try:
        out = fn(text).decode("utf-8")
    except (ValueError, OverflowError):  # binascii.Error and UnicodeError subclass ValueError
        return None
    if not out.strip() or out == text or len(out) > len(text):
        return None
    return out if all(c.isprintable() or c in "\r\n\t" for c in out) else None


# --- ciphers and scoring ------------------------------------------------------

def caesar(text: str, shift: int) -> str:
    out = []
    for c in text:
        if c in string.ascii_letters:
            base = ord("A") if c.isupper() else ord("a")
            c = chr((ord(c) - base + shift) % 26 + base)
        out.append(c)
    return "".join(out)


def rot13(text: str) -> str:
    return codecs.decode(text, "rot_13")


def rot47(text: str) -> str:
    return "".join(chr(33 + (ord(c) - 33 + 47) % 94) if 33 <= ord(c) <= 126 else c for c in text)


def english_score(text: str) -> float:
    """Share of letters that belong to known words (0..1)."""
    tokens = re.findall(r"[A-Za-z]+", text)
    total = sum(map(len, tokens))
    if not total:
        return 0.0
    return sum(len(t) for t in tokens if t.lower() in WORDS) / total


def is_readable(text: str) -> bool:
    if FLAG_RE.search(text):
        return True
    hits = [t for t in re.findall(r"[A-Za-z]+", text) if len(t) > 1 and t.lower() in WORDS]
    return len(hits) >= 2 and english_score(text) >= 0.5


def auto_rotate(text: str):
    """Best readable ROT13 / ROT47 / Caesar variant as (name, text), or None."""
    variants = [("ROT13", rot13(text)), ("ROT47", rot47(text))]
    variants += [(f"Caesar+{n}", caesar(text, n)) for n in range(1, 26) if n != 13]
    good = [v for v in variants if is_readable(v[1])]
    return max(good, key=lambda v: (bool(FLAG_RE.search(v[1])), english_score(v[1]))) if good else None


def magic_unpeel(payload: str, auto_rot: bool = False):
    """Depth-first search through encoding layers. Returns (result, trace)."""
    seen = set()
    best = [(0.0, 0, payload.strip(), [])]  # (score, depth, text, trace)
    nodes = 0

    def walk(text, trace):
        nonlocal nodes
        if text in seen or nodes >= MAX_NODES or len(trace) >= MAX_DEPTH:
            return None
        seen.add(text)
        nodes += 1
        if is_readable(text) or KEY_HINT_RE.search(text):  # a key hint marks a ciphertext
            return text, trace
        if auto_rot:
            hit = auto_rotate(text)
            if hit:
                return hit[1], trace + [(hit[0], hit[1])]
        candidate = (english_score(text), len(trace), text, trace)
        if candidate[:2] > best[0][:2]:
            best[0] = candidate
        for name, fn in DECODERS:
            if len(text) < MIN_AUTO_LEN.get(name, 0):
                continue
            out = try_decode(fn, text)
            if out is not None:
                found = walk(out, trace + [(name, out)])
                if found:
                    return found
        if auto_rot:
            # ROT47 as a bridge: it may turn symbol soup back into a base alphabet.
            turned = rot47(text)
            for name in ("Base32", "Base64"):
                if try_decode(DECODER_MAP[name], text) is None and try_decode(DECODER_MAP[name], turned):
                    found = walk(turned, trace + [("ROT47", turned)])
                    if found:
                        return found
        return None

    result = walk(payload.strip(), [])
    if result is None:
        result = best[0][2], best[0][3]
    text, trace = result
    return text, [f"[{i:02d}] {name} -> {out[:60]!r}" for i, (name, out) in enumerate(trace, 1)]


# --- Vigenere -----------------------------------------------------------------

def vigenere(text: str, key: str, decrypt: bool = True) -> str:
    if not re.fullmatch(r"[A-Za-z]+", key):
        raise ValueError("Vigenere key must contain ASCII letters only")
    shifts = cycle((ord(k) - ord("a")) * (-1 if decrypt else 1) for k in key.lower())
    return "".join(caesar(c, next(shifts)) if c in string.ascii_letters else c for c in text)


def _chi_square(letters: str) -> float:
    n = len(letters)
    return sum((letters.count(chr(97 + i)) - n * f / 100) ** 2 / (n * f / 100)
               for i, f in enumerate(ENGLISH_FREQ))


def vigenere_crack(text: str, extra_words=(), max_key: int = 12, top: int = 5):
    """Rank keys from a dictionary and per-column frequency analysis."""
    letters = "".join(c for c in text.lower() if c in string.ascii_lowercase)
    if not letters:
        return []
    keys = {w.lower() for w in (*KEY_WORDS, *extra_words) if re.fullmatch(r"[A-Za-z]+", w)}
    for size in range(1, min(max_key, len(letters) // 2) + 1):
        keys.add("".join(
            min(string.ascii_lowercase,
                key=lambda k: _chi_square(caesar(letters[i::size], -(ord(k) - 97))))
            for i in range(size)))
    ranked = []
    for key in keys:
        plain = vigenere(text, key)
        fit = _chi_square("".join(c for c in plain.lower() if c in string.ascii_lowercase))
        ranked.append((english_score(plain), -fit / len(letters), -len(key), key, plain))
    return [(key, plain) for *_, key, plain in sorted(ranked, reverse=True)[:top]]


# --- bit operations -----------------------------------------------------------

def bit_op(data: bytes, op: str, bits: int, times: int = 1, stream: bool = False) -> bytes:
    """Apply shl/shr/rol/ror per byte, or across the whole buffer when stream=True."""
    if bits < 0 or times < 0:
        raise ValueError("bit count and --times must be non-negative")
    if not data:
        return data
    width = len(data) * 8 if stream else 8
    mask = (1 << width) - 1

    def apply(value):
        if op == "shl":
            return (value << bits) & mask if bits < width else 0
        if op == "shr":
            return value >> bits
        n = bits % width
        if op == "ror":
            n = (width - n) % width
        return ((value << n) | (value >> (width - n))) & mask

    for _ in range(min(times, 10_000)):
        if stream:
            data = apply(int.from_bytes(data, "big")).to_bytes(len(data), "big")
        else:
            data = bytes(map(apply, data))
    return data


# --- TryHackMe "Break It" -----------------------------------------------------

INSANE_T2 = (
    "GZXSMPKXH4RGE4TKGQSVKYS3HJEUCXDMGJPDAXCSIE2SGQSIIFIWQRJZGBUUGKJJFU4T24DJIFISQSZSFY4VKMKUGZXSI2DL"
    "HRRTSXLKGQSVKYS3HUSG4LJQGFCW4OCOIE2SIZTAGQSSCJLFGBUUGKJJFU4T4J3NFNOUGM2BFY4VKMKUGZXSMPKXH4RGE4TK"
    "GQSVKYS3HNQVMXRMGEVFGL2NIE2SIIKMIFIWOQTRGBUUGKJJFU4T4J3NIMXWMSJGFY4VKMKUGZXSMPKXFURTKNJVGQSVKYS3"
    "HNQVMXRMGFQTIQKPIE2SGQSIIFIWQRJZGBUUGKJJFU4T24DJIFISQTRTFY4VKMKUGZXSMPKXFURTKNJVGQSVKYS3HNQVMXRM"
    "GFCW4OCOIE2SGLKDIFIWQY2FGBUUGKJJFU4T4XRKFNOUGKR6FY4VKMKUGRNCIX2SH4RGE4TKGQSVKYS3HUSG4LJQGBSDQJSM"
    "IE2SGQSIIFIWSQKRGBUUGKJJFU4T4URGFNOUGM2BFY4VKMKUGZXSI3CKIQXTU4JJGQSVKYS3IA3SURS6GFQTIQKPIE2SIZTA"
    "IFIWQRJZGBUUGKJJFU4T4XRKFNOUGM2BFY4VKMKUGRNCGNLGHRRTSXLKGQSVKYS3HUSG4LJQGFQTIQKPIE2SGLKDIFIWSU2Z"
    "GBUUGKJJFU4T24DJIFISQSZSFY4VKMKUHRES6NZNH4RGE4TKGQSVKYS3HUSG4LJQGFQTIQKPIE2SGLKDGRCWAZRHGBUUGKJJ"
    "FU4T4J3NFNOUGKR6FY4VKMKUHRES2Y2OHRRTSXLKGQSVKYS3HJEUCXDMGJPDAXCSIE2SIIKMIFIWOQTRGBUUGKJJFU4T4J3N"
    "FNOUKXBSFY4VKMKUHRES2Y2OHRRTSXLKGQSVKYS3IA3SURS6GFCW4OCOIE2SIIKMIFIWQRJZGBUUGKJJFU4T24DJFNOUKXBS"
    "FY4VKMKUGZXSI2DLHRRTSXLKGQSVKYS3IFHUC2TCGFCW4OCOIE2SIIKMGRCWEUSYGBUUGKJJFU4T24DJIFISQTRTFY4VKMKU"
    "GRNCIX2SIBYW2X3SGQSVKYS3HUSG4LJQJA3E6ZKAIE2SIIKMGQSSCJLFGBUUGKJJFU4T4URGIMXWMSJGFY4VKMKUGRNCGNLG"
    "HRRTSXLKGQSVKYS3HJET6ORII5YDIXB7IE2SGQSIIFIWOQTRGBUUGKJJFU4T4DJFNOUGKR6FY4VKMKUHRES6NZNH4RGE4TKG"
    "QSVKYS3IA3SSMR2GITU6SSQIE2SIIKMIFIWSQKRGBUUGKJJFU4T24DJIFISQSZSFY4VKMKUGZXSMPKXGQUUQXKNGQSVKYS3H"
    "USG4LJQGFCW4OCOIE2SIZTAIFIWQRJZGBUUGKJJFU4T4URGGZZFUKLIFY4VKMKUGRNCIX2SH4RGE4TKGQSVKYS3HJET6ORII"
    "5YDIXB7IE2SGQSIIFIWSQKRGBUUGKJJFU4T4XRKFNOUGLJ7FY4VKMKUGRNCIX2SIBYW2X3SGQSVKYS3HJET6ORII5YDIXB7I"
    "E2SIZTAIFIWSU2ZGBUUGKJJFU4T4XRKIFISQRKP"
)

# The published INSANE_T2 string is 1575 chars long and decodes to garbage past offset 1212:
# one Base32 symbol was lost. "2" at that offset is the only candidate that decodes cleanly.
INSANE_T2_REPAIR = (1212, "2")

# Each step is a decoder name, "rot13", "rot47", "vigenere-hint", "hex-to-bytes", "fix-pad",
# "repair" or a bit op tuple (op, bits, stream). A "(key: ...)" suffix is kept aside for Vigenere.
THM_TASKS = (
    ("Task 2", "Easy", "PJXHQ4S7GEZV6ZTDOZQQ====", ("Base32", "rot13")),
    ("Task 2", "Moderate", "NjZMKVhATl1EcEI2Jio4Q0xuVy1EZSo5ZkFLV0M6QVUtPFpGQ0InIkReYg==",
     ("Base64", "ASCII85", "vigenere-hint")),
    ("Task 2", "Hard", r"-!r/X,]n/Z-Zs\X,X$,rI<@]#-9Oh,-=A]R-p9\+",
     ("ASCII85", "rot47", "Base64", "Base32", "rot13")),
    ("Task 2", "Insane", INSANE_T2,
     ("repair", "Base32", "ASCII85", "Base91", "Decimal", "Hex", "Base64", "Base58", "vigenere-hint")),
    ("Task 3", "Moderate",
     "2D 37 2B 19 31 99 31 B3 B2 AB A5 18 32 37 20 B3 B2 AC 2D 1A 31 B4 A1 3A A4 A3 9C B4 AD 36 AC 9E",
     (("shl", 1, True), "fix-pad", "Base64", "rot13")),
    ("Task 3", "Hard",
     "19 1A 1C 99 1C 9C A8 38 27 B2 34 27 B9 27 26 28 3C 3B AA 28 A5 AA 2A 29 3C 29 B2 B2 21 B1 AC A6 "
     "1C AC 29 A8 38 99 2C",
     (("rol", 1, False), "Base58", "rot13")),
    ("Task 3", "Insane",
     "A9 A8 2B EE 2A AA C9 C8 C9 AA A8 0F 2A 8A AA EE A9 8A CA A8 A9 4F 6D 46 E9 A8 A8 0F A9 8A 6D 86 "
     "A9 AA A9 26 2A 8A 48 E8",
     (("rol", 3, False), "Base64", "hex-to-bytes", ("shl", 2, True), "ASCII85", "rot13")),
)


def run_recipe(data: str, steps) -> str:
    cur, key = data, None
    for step in steps:
        if isinstance(step, tuple):
            op, bits, stream = step
            raw = cur if isinstance(cur, bytes) else d_hex(cur)
            cur = bit_op(raw, op, bits, stream=stream).decode("latin-1")
        elif step == "repair":
            offset, symbol = INSANE_T2_REPAIR
            if len(cur) % 8:  # skip if the string is already complete
                cur = cur[:offset] + symbol + cur[offset:]
        elif step == "hex-to-bytes":
            cur = bytes.fromhex(cur)
        elif step == "fix-pad":
            cur = re.sub(r"<$", "=", cur)  # the right shift dropped the last bit of '='
        elif step == "rot13":
            cur = rot13(cur)
        elif step == "rot47":
            cur = rot47(cur)
        elif step == "vigenere-hint":
            if not key:
                raise ValueError("no '(key: ...)' hint found")
            cur = vigenere(cur, key)
        else:
            cur = DECODER_MAP[step](cur).decode("utf-8")
        if isinstance(cur, str):
            hint = KEY_HINT_RE.search(cur)
            if hint:
                cur, key = cur[:hint.start()], hint.group(1)
    return cur


def solve_thm() -> int:
    failed = 0
    print(f"{'Task':<7} {'Level':<9} Answer")
    print("-" * 48)
    for task, level, data, steps in THM_TASKS:
        try:
            plain = run_recipe(data, steps)
            answer = plain if FLAG_RE.fullmatch(plain) else f"THM{{{plain}}}"
        except ValueError as exc:
            failed += 1
            answer = f"FAILED: {exc}"
        print(f"{task:<7} {level:<9} {answer}")
    return 1 if failed else 0


# --- CLI ----------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="crypto_chef.py", description="Layered decoder and cipher toolkit.",
        epilog="Put '--' before an input that starts with '-'. Use '-' to read stdin.")
    p.add_argument("input", nargs="?", help="payload to process")
    p.add_argument("--solve-thm", action="store_true", help="solve the 'Break It' tasks")
    p.add_argument("--auto-rot", action="store_true", help="try ROT13/ROT47/Caesar after each layer")
    p.add_argument("--no-unpeel", action="store_true", help="skip base decoding")
    p.add_argument("--rot13", action="store_true", help="apply ROT13 to the input")
    p.add_argument("--rot47", action="store_true", help="apply ROT47 to the input")
    vig = p.add_mutually_exclusive_group()
    vig.add_argument("--vigenere", metavar="KEY", help="Vigenere-decrypt the peeled result")
    vig.add_argument("--vigenere-crack", action="store_true", help="guess the Vigenere key")
    p.add_argument("--wordlist", metavar="FILE", help="extra keys for --vigenere-crack")
    ops = p.add_mutually_exclusive_group()
    for name, text in (("shl", "shift left"), ("shr", "shift right"),
                       ("rol", "rotate left"), ("ror", "rotate right")):
        ops.add_argument(f"--{name}", type=int, metavar="N", help=f"{text} hex input by N bits")
    p.add_argument("--times", type=int, default=1, metavar="K", help="repeat the bit op K times")
    p.add_argument("--stream", action="store_true", help="carry bits across byte boundaries")
    p.add_argument("--fix-padding", action="store_true", help="turn a trailing '<' into '='")
    return p


def run(args) -> int:
    data = sys.stdin.read(MAX_INPUT + 1) if args.input == "-" else args.input
    if len(data) > MAX_INPUT:
        raise ValueError(f"input exceeds {MAX_INPUT} characters")
    data = data.strip()

    for op in ("shl", "shr", "rol", "ror"):
        bits = getattr(args, op)
        if bits is None:
            continue
        raw = bit_op(d_hex(data), op, bits, args.times, args.stream)
        data = raw.decode("latin-1")
        if not all(32 <= b < 127 for b in raw):
            print(f"[bit] non-printable result, hex: {raw.hex(' ').upper()}")
            return 0
        print(f"[bit] {op} {bits} x{args.times} -> {data}")
    if args.fix_padding:
        data = re.sub(r"<$", "=", data)
    if args.rot47:
        data = rot47(data)
    if args.rot13:
        data = rot13(data)

    if not args.no_unpeel:
        data, trace = magic_unpeel(data, args.auto_rot)
        print(*trace, sep="\n") if trace else print("[--] no layers decoded")

    if args.vigenere or args.vigenere_crack:
        hint = KEY_HINT_RE.search(data)
        if hint:
            print(f"[hint] embedded key: {hint.group(1)}")
            data = data[:hint.start()]
        if args.vigenere:
            data = vigenere(data, args.vigenere)
        else:
            words = [hint.group(1)] if hint else []
            if args.wordlist:
                with open(args.wordlist, encoding="utf-8", errors="ignore") as fh:
                    words += [line.strip() for line in fh]
            ranked = vigenere_crack(data, words)
            if not ranked:
                raise ValueError("nothing to crack: no letters in the text")
            for key, plain in ranked:
                print(f"[key={key}] {plain[:70]}")
            data = ranked[0][1]

    print(f"\nFINAL: {data}")
    return 0


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.solve_thm:
        return solve_thm()
    if args.input is None:
        parser.error("input is required unless --solve-thm is used")
    try:
        return run(args)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
