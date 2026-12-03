# CryptoChef CLI

Layered decoder, classic ciphers and bit operations. Python 3 standard library only.

```bash
nix-shell -p python3
python3 crypto_chef.py --help
```

## Features

- Auto-unpeeling: Binary, Decimal, ASCII85 (plain and `<~ ~>`), Base16, Hex, Base32, Base64,
  Base85, Base58, Base62, basE91
- `--auto-rot`: ROT13, ROT47 and all Caesar shifts, accepted when the result looks like English or `THM{...}`
- `--vigenere KEY`, `--vigenere-crack` (dictionary + frequency analysis, `--wordlist FILE`)
- `--shl/--shr/--rol/--ror N` on hex input, with `--times K` and `--stream`

## Examples

```bash
# Base layers
python3 crypto_chef.py '72 101 108 108 111'
python3 crypto_chef.py '01001000 01101001'
python3 crypto_chef.py '<~87cURD]j7BEbo80~>'
echo -n 'SGVsbG8=' | python3 crypto_chef.py -

# Auto rotation
python3 crypto_chef.py --auto-rot 'PJXHQ4S7GEZV6ZTDOZQQ===='

# Input starting with '-' goes after '--'
python3 crypto_chef.py --auto-rot -- '-!r/X,]n/Z-Zs\X,X$,rI<@]#-9Oh,-=A]R-p9\+'

# Vigenere (a trailing "(key: ...)" hint is stripped before decryption)
python3 crypto_chef.py --vigenere tango 'NjZMKVhATl1EcEI2Jio4Q0xuVy1EZSo5ZkFLV0M6QVUtPFpGQ0InIkReYg=='
python3 crypto_chef.py --vigenere-crack --no-unpeel 'B lhb jbgrtske podaee'

# Bit operations: per byte by default, --stream carries bits between bytes
python3 crypto_chef.py --rol 1 --times 8 --no-unpeel '414243'
python3 crypto_chef.py --rol 1 --auto-rot '19 1A 1C 99 1C 9C A8 38 27 B2 34 27 B9 27 26 28 3C 3B AA 28 A5 AA 2A 29 3C 29 B2 B2 21 B1 AC A6 1C AC 29 A8 38 99 2C'
python3 crypto_chef.py --shl 1 --stream --fix-padding --auto-rot '2D 37 2B 19 31 99 31 B3 B2 AB A5 18 32 37 20 B3 B2 AC 2D 1A 31 B4 A1 3A A4 A3 9C B4 AD 36 AC 9E'

# TryHackMe "Break It"
python3 crypto_chef.py --solve-thm
```

## Notes

- `--solve-thm` replays a fixed, per-task recipe; it does not discover the chains by itself.
- The Task 2 Insane input as stored is missing one Base32 symbol. The solver restores `2` at
  offset 1212, the only candidate found that decodes cleanly through every layer.
- Task 3 Insane decodes to `God of shifs` as the data stands (probably a typo for "shifts").
- Answers are printed wrapped as `THM{...}`; adjust the format if the room expects otherwise.
- A right shift drops bits: `--fix-padding` restores a trailing `=` that became `<`.
