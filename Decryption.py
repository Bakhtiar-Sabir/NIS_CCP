#!/usr/bin/env python3
"""
affine_playfair_decrypt.py
Decrypt ciphertext produced by Affine -> Playfair composition.
Usage:
    python3 affine_playfair_decrypt.py --ciphertext "CIPHERTEXT" --affine-a 5 --affine-b 8 --pf-key "COMPLEXKEYPHRASE"

Options:
- --try-all-affine : instead of using provided affine key, try all valid affine keys and rank results by an English score
- --infile / --outfile to read/write files

"""
import argparse
import sys
import math
from typing import List

ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"

DIGRAM_FREQ = {
 "TH":2.71,"HE":2.33,"IN":2.03,"ER":1.78,"AN":1.61,"RE":1.41,"ND":1.32,
 "AT":1.31,"ON":1.13,"NT":1.13,"HA":1.07,"ES":1.07,"ST":1.05,"EN":1.0,
 "ED":0.94,"TO":0.93,"IT":0.89,"OU":0.83,"EA":0.82,"HI":0.7
}
COMMON_WORDS = ["THE","AND","TO","OF","IN","IS","IT","YOU","THAT","HE","WAS","FOR","ON","ARE","AS","WITH"]


def sanitize(s: str) -> str:
    return "".join([c for c in s.upper() if c.isalpha()]).replace('J','I')


def modinv(a: int, m: int) -> int:
    a = a % m
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    return None


def affine_decrypt(ciphertext: str, a: int, b: int) -> str:
    inv = modinv(a, 26)
    if inv is None:
        return None
    s = sanitize(ciphertext)
    out = []
    for ch in s:
        val = (ord(ch)-65)
        p = (inv * (val - b)) % 26
        out.append(chr(p + 65))
    return ''.join(out)


def make_playfair_square(key: str) -> List[str]:
    k = sanitize(key).replace('J','I')
    seen = set(); sq = []
    for ch in k + ALPHABET:
        if ch not in seen:
            seen.add(ch); sq.append(ch)
    return sq


def playfair_decrypt(ciphertext: str, key: List[str]) -> str:
    sq = list(key) if isinstance(key, (list,tuple)) else list(key)
    idx = {ch: i for i,ch in enumerate(sq)}
    c = sanitize(ciphertext)
    out_chars = []
    for i in range(0, len(c), 2):
        a = c[i]; b = c[i+1]
        ia = idx[a]; ib = idx[b]
        ra,ca = divmod(ia,5); rb,cb = divmod(ib,5)
        if ra == rb:
            out_chars.append(sq[ra*5 + (ca-1)%5])
            out_chars.append(sq[rb*5 + (cb-1)%5])
        elif ca == cb:
            out_chars.append(sq[((ra-1)%5)*5 + ca])
            out_chars.append(sq[((rb-1)%5)*5 + cb])
        else:
            out_chars.append(sq[ra*5 + cb])
            out_chars.append(sq[rb*5 + ca])
    return ''.join(out_chars)


def digram_score(text: str) -> float:
    s = 0.0
    for i in range(len(text)-1):
        d = text[i:i+2]
        s += DIGRAM_FREQ.get(d, 0)
    return s


def english_score(text: str) -> float:
    t = text.upper()
    s = digram_score(t)
    for w in COMMON_WORDS:
        s += 2 * t.count(w)
    return s


def compose_decrypt(ciphertext: str, pf_key: str, affine_a: int, affine_b: int) -> str:
    # Playfair decrypt then Affine decrypt
    sq = make_playfair_square(pf_key)
    mid = playfair_decrypt(ciphertext, sq)
    plain = affine_decrypt(mid, affine_a, affine_b)
    return plain


def try_all_affine(ciphertext: str, pf_key: str, top_n: int = 10):
    sq = make_playfair_square(pf_key)
    mid = playfair_decrypt(ciphertext, sq)
    candidates = []
    for a in range(1,26,2):
        if math.gcd(a,26) != 1: continue
        for b in range(26):
            pt = affine_decrypt(mid, a, b)
            if pt is None: continue
            sc = english_score(pt)
            candidates.append((sc, (a,b), pt))
    candidates.sort(reverse=True, key=lambda x: x[0])
    return candidates[:top_n]


def parse_args():
    p = argparse.ArgumentParser(description='Affine -> Playfair decryptor')
    p.add_argument('--ciphertext', help='Ciphertext string to decrypt')
    p.add_argument('--infile', help='File to read ciphertext from')
    p.add_argument('--affine-a', type=int, help='Affine multiplier a (must be coprime with 26)')
    p.add_argument('--affine-b', type=int, help='Affine shift b')
    p.add_argument('--pf-key', type=str, default='COMPLEXKEYPHRASE', help='Playfair key phrase')
    p.add_argument('--outfile', help='Optional file to write plaintext to')
    p.add_argument('--try-all-affine', action='store_true', help='Try all affine keys and rank results')
    p.add_argument('--top', type=int, default=6, help='Number of top candidates to show when using --try-all-affine')
    return p.parse_args()


def main():
    args = parse_args()
    if not args.ciphertext and not args.infile:
        print('Provide --ciphertext or --infile', file=sys.stderr); sys.exit(2)
    if args.infile:
        with open(args.infile, 'r', encoding='utf-8') as f:
            ciphertext = f.read()
    else:
        ciphertext = args.ciphertext
    ciphertext = sanitize(ciphertext)

    if args.try_all_affine:
        candidates = try_all_affine(ciphertext, args.pf_key, top_n=args.top)
        out_lines = []
        for sc, (a,b), pt in candidates:
            out_lines.append(f"score={sc:.2f} affine=({a},{b}) plaintext=\n{pt[:400]}\n")
        out = "\n---\n".join(out_lines)
        if args.outfile:
            with open(args.outfile, 'w', encoding='utf-8') as f: f.write(out)
        else:
            print(out)
        return

    # deterministic decryption using provided affine key
    if args.affine_a is None or args.affine_b is None:
        print('Provide --affine-a and --affine-b for deterministic decrypt, or use --try-all-affine', file=sys.stderr); sys.exit(2)
    if modinv(args.affine_a, 26) is None:
        print(f"Affine a={args.affine_a} is not invertible mod 26. Choose an odd a not divisible by 13.", file=sys.stderr); sys.exit(2)
    plaintext = compose_decrypt(ciphertext, args.pf_key, args.affine_a, args.affine_b)
    if args.outfile:
        with open(args.outfile, 'w', encoding='utf-8') as f: f.write(plaintext)
    else:
        print(plaintext)

if __name__ == '__main__':
    main()
