
"""
affine_playfair_encrypt.py
Encrypt plaintext using Affine -> Playfair composition.
Usage:
    python3 affine_playfair_encrypt.py --plaintext "Your message here" --affine-a 5 --affine-b 8 --pf-key "COMPLEXKEYPHRASE"

Outputs ciphertext to stdout. Also can read plaintext from a file with --infile and write ciphertext to a file with --outfile.

Notes:
- Uses standard Playfair rules with J merged into I and padding with 'X' for repeated letters or odd-final.
- Affine operates on A-Z (J already mapped to I).

"""
import argparse
import sys
from typing import List

ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"  # J merged with I


def sanitize(s: str) -> str:
    return "".join([c for c in s.upper() if c.isalpha()]).replace('J','I')


def modinv(a: int, m: int) -> int:
    a = a % m
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    return None


def affine_encrypt(plaintext: str, a: int, b: int) -> str:
    p = sanitize(plaintext)
    return ''.join(chr(((a * (ord(ch) - 65) + b) % 26) + 65) for ch in p)


def make_playfair_square(key: str) -> List[str]:
    k = sanitize(key).replace('J','I')
    seen = set()
    sq = []
    for ch in k + ALPHABET:
        if ch not in seen:
            seen.add(ch)
            sq.append(ch)
    return sq  # list of 25 chars


def playfair_encrypt(plaintext: str, key: str) -> str:
    sq = make_playfair_square(key)
    s = sanitize(plaintext).replace('J','I')
    digraphs = []
    i = 0
    while i < len(s):
        a = s[i]
        b = s[i+1] if i+1 < len(s) else 'X'
        if a == b:
            digraphs.append(a + 'X')
            i += 1
        else:
            digraphs.append(a + b)
            i += 2
    if len(digraphs) and len(digraphs[-1]) == 1:
        digraphs[-1] = digraphs[-1] + 'X'
    out = []
    for dg in digraphs:
        a, b = dg
        ia = sq.index(a)
        ib = sq.index(b)
        ra, ca = divmod(ia, 5)
        rb, cb = divmod(ib, 5)
        if ra == rb:
            out.append(sq[ra*5 + (ca+1) % 5])
            out.append(sq[rb*5 + (cb+1) % 5])
        elif ca == cb:
            out.append(sq[((ra+1) % 5) * 5 + ca])
            out.append(sq[((rb+1) % 5) * 5 + cb])
        else:
            out.append(sq[ra*5 + cb])
            out.append(sq[rb*5 + ca])
    return ''.join(out)


def compose_encrypt(plaintext: str, a: int, b: int, pf_key: str) -> str:
    # Affine then Playfair: encrypt plaintext with affine, then treat result as Playfair plaintext
    mid = affine_encrypt(plaintext, a, b)
    ciphertext = playfair_encrypt(mid, pf_key)
    return ciphertext


def parse_args():
    p = argparse.ArgumentParser(description='Affine -> Playfair encryptor')
    p.add_argument('--plaintext', help='Plaintext string to encrypt')
    p.add_argument('--infile', help='File to read plaintext from')
    p.add_argument('--affine-a', type=int, default=5, help='Affine multiplier a (must be coprime with 26)')
    p.add_argument('--affine-b', type=int, default=8, help='Affine shift b')
    p.add_argument('--pf-key', type=str, default='COMPLEXKEYPHRASE', help='Playfair key phrase')
    p.add_argument('--outfile', help='Optional file to write ciphertext to')
    return p.parse_args()


def main():
    args = parse_args()
    if not args.plaintext and not args.infile:
        print('Provide --plaintext or --infile', file=sys.stderr)
        sys.exit(2)
    if args.infile:
        with open(args.infile, 'r', encoding='utf-8') as f:
            plaintext = f.read()
    else:
        plaintext = args.plaintext

    # sanity check affine 'a'
    if modinv(args.affine_a, 26) is None:
        print(f"Affine a={args.affine_a} is not invertible mod 26. Choose an odd a not divisible by 13.", file=sys.stderr)
        sys.exit(2)

    ciphertext = compose_encrypt(plaintext, args.affine_a, args.affine_b, args.pf_key)
    if args.outfile:
        with open(args.outfile, 'w', encoding='utf-8') as f:
            f.write(ciphertext)
    else:
        print(ciphertext)


if __name__ == '__main__':
    main()
