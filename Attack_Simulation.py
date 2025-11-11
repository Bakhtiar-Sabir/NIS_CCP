#!/usr/bin/env python3
"""
affine_playfair_attack_final.py
Robust attack for Affine -> Playfair ciphertexts (improved).
This version accepts ciphertext input and prints:
 - guessed Playfair square (as 5x5 matrix)
 - guessed Affine key (a,b)
 - recovered plaintext (best run)
 - a simple "success rate" heuristic computed over multiple runs

Usage examples:
    python3 affine_playfair_attack_final.py --ciphertext "TDMEYTAI..." --time-budget 30 --runs 4 --verbose
    python3 affine_playfair_attack_final.py --infile cipher.txt --runs 6 --time-budget 20

Notes:
- Success rate is a heuristic: a run is counted as "successful" if the recovered plaintext
  has a high english score or contains common English words (e.g. THE, AND). This is useful
  when the original plaintext is unknown.
- For maximum reliability increase --time-budget and --runs.
"""

import math, random, time, sys, argparse

ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"

DIGRAM_FREQ = {
 "TH":2.71,"HE":2.33,"IN":2.03,"ER":1.78,"AN":1.61,"RE":1.41,"ND":1.32,
 "AT":1.31,"ON":1.13,"NT":1.13,"HA":1.07,"ES":1.07,"ST":1.05,"EN":1.0,
 "ED":0.94,"TO":0.93,"IT":0.89,"OU":0.83,"EA":0.82,"HI":0.7
}

COMMON_WORDS = ["THE","AND","TO","OF","IN","IS","IT","YOU","THAT","HE","WAS","FOR","ON","ARE","AS","WITH"]
MORE_COMMON = COMMON_WORDS + ["THIS","THERE","FROM","WHAT","WOULD","THEIR","ABOUT","THEY","HAVE","HAS","THEN","WHEN","YOUR","CAN","ALL","OTHER","IF","MY","SO","NO","YES","QUICK","BROWN","FOX","JUMPS","OVER","LAZY","DOG"]

# -------------------- utilities (sanitize, affine, playfair) --------------------

def sanitize(s):
    return "".join([c for c in s.upper() if c.isalpha()]).replace('J','I')


def modinv(a,m):
    a=a%m
    for x in range(1,m):
        if (a*x)%m==1:
            return x
    return None


def affine_decrypt(ciphertext,a,b):
    inv = modinv(a,26)
    if inv is None:
        return None
    s = sanitize(ciphertext)
    out = []
    for ch in s:
        val = (ord(ch)-65)
        p = (inv * (val - b)) % 26
        out.append(chr(p + 65))
    return ''.join(out)


def affine_encrypt(plaintext,a,b):
    p = sanitize(plaintext)
    return ''.join(chr(((a*(ord(ch)-65)+b)%26)+65) for ch in p)


def make_playfair_square(key):
    k = sanitize(key).replace('J','I')
    seen = set(); sq = []
    for ch in k + ALPHABET:
        if ch not in seen:
            seen.add(ch); sq.append(ch)
    return sq


def playfair_encrypt(plaintext,key):
    sq = make_playfair_square(key)
    s = sanitize(plaintext).replace('J','I')
    digraphs=[]
    i=0
    while i<len(s):
        a = s[i]
        b = s[i+1] if i+1<len(s) else 'X'
        if a==b:
            digraphs.append(a+'X'); i+=1
        else:
            digraphs.append(a+b); i+=2
    if len(digraphs) and len(digraphs[-1])==1:
        digraphs[-1] = digraphs[-1]+'X'
    out=[]
    for dg in digraphs:
        a,b = dg
        ia = sq.index(a); ib = sq.index(b)
        ra,ca = divmod(ia,5); rb,cb = divmod(ib,5)
        if ra==rb:
            out.append(sq[ra*5 + (ca+1)%5] + sq[rb*5 + (cb+1)%5])
        elif ca==cb:
            out.append(sq[((ra+1)%5)*5 + ca] + sq[((rb+1)%5)*5 + cb])
        else:
            out.append(sq[ra*5 + cb] + sq[rb*5 + ca])
    return ''.join(out)


def playfair_decrypt(ciphertext, key):
    sq = list(key) if isinstance(key, (list,tuple)) else list(key)
    idx = {ch: i for i,ch in enumerate(sq)}
    c = sanitize(ciphertext)
    out_chars = []
    for i in range(0, len(c), 2):
        a = c[i]; b = c[i+1]
        ia = idx[a]; ib = idx[b]
        ra,ca = divmod(ia,5); rb,cb = divmod(ib,5)
        if ra == rb:
            out_chars.append(sq[ra*5 + (ca-1)%5]); out_chars.append(sq[rb*5 + (cb-1)%5])
        elif ca == cb:
            out_chars.append(sq[((ra-1)%5)*5 + ca]); out_chars.append(sq[((rb-1)%5)*5 + cb])
        else:
            out_chars.append(sq[ra*5 + cb]); out_chars.append(sq[rb*5 + ca])
    return ''.join(out_chars)

# -------------------- scoring --------------------

def digram_score(text):
    s = 0.0
    for i in range(len(text)-1):
        d = text[i:i+2]
        s += DIGRAM_FREQ.get(d, 0)
    return s


def english_score(text):
    t = text.upper()
    s = digram_score(t)
    wscore = 0
    for w in MORE_COMMON:
        cnt = t.count(w)
        if cnt: wscore += cnt * len(w)
    # penalty for long non-vowel runs
    longest_non_vowel_run = 0; run = 0
    for ch in t:
        if ch in "AEIOUY": run = 0
        else:
            run += 1
            if run > longest_non_vowel_run: longest_non_vowel_run = run
    penalty = max(0, longest_non_vowel_run - 7) * 0.5
    return s + wscore*2.5 - penalty

# -------------------- integrated evaluation --------------------

_eval_cache = {}

def score_square_with_affine_search(cipher, square):
    key_t = tuple(square)
    if key_t in _eval_cache:
        return _eval_cache[key_t]
    mid = playfair_decrypt(cipher, square)
    best = -1e9; best_plain = None; best_aff = None
    for a in range(1,26,2):
        if math.gcd(a,26)!=1: continue
        for b in range(26):
            pt = affine_decrypt(mid,a,b)
            if pt is None: continue
            sc = english_score(pt)
            if sc>best:
                best=sc; best_plain=pt; best_aff=(a,b)
    _eval_cache[key_t] = (best, best_plain, best_aff)
    return best, best_plain, best_aff

# -------------------- neighbor moves + annealing --------------------

def random_neighbor(square):
    sq = square[:]
    move_type = random.randrange(5)
    if move_type == 0:
        i,j = random.sample(range(25),2); sq[i], sq[j] = sq[j], sq[i]
    elif move_type == 1:
        i = random.randrange(25); j = random.randrange(25)
        if i>j: i,j = j,i
        sq[i:j+1] = reversed(sq[i:j+1])
    elif move_type == 2:
        row = random.randrange(5); shift = random.choice([-1,1]); rstart = row*5
        rowvals = sq[rstart:rstart+5]
        rowvals = rowvals[1:]+rowvals[:1] if shift==1 else rowvals[-1:]+rowvals[:-1]
        sq[rstart:rstart+5] = rowvals
    elif move_type == 3:
        r1,r2 = random.sample(range(5),2)
        for c in range(5): i1=r1*5+c; i2=r2*5+c; sq[i1],sq[i2]=sq[i2],sq[i1]
    else:
        c1,c2 = random.sample(range(5),2)
        for r in range(5): i1=r*5+c1; i2=r*5+c2; sq[i1],sq[i2]=sq[i2],sq[i1]
    return sq


def simulated_anneal_square(cipher, time_budget=12.0, start_temp=5.0, end_temp=0.05, seed_keys=None, verbose=False):
    start = time.time(); _eval_cache.clear()
    if seed_keys is None:
        seed_keys = ['COMPLEXKEYPHRASE','KEYWORD','SECRETKEY','PLAYFAIR','EXAMPLEKEY','MYPASS','COMPLEX','KEYPHRASE','PHRASE','COMPLEXKEY','SECRET','PASSWORD','ADMIN']
    def seed_to_square(seed): return make_playfair_square(seed)
    best_sq=None; best_score=-1e9; best_plain=None; best_aff=None
    for seed in seed_keys:
        sq = seed_to_square(seed); sc,plain,aff = score_square_with_affine_search(cipher,sq)
        if sc>best_score: best_score=sc; best_sq=sq[:]; best_plain=plain; best_aff=aff
    if best_sq is None:
        best_sq=list(ALPHABET); random.shuffle(best_sq); best_score,best_plain,best_aff=score_square_with_affine_search(cipher,best_sq)
    current_sq = best_sq[:]; current_score = best_score; current_plain = best_plain; current_aff = best_aff
    it=0; last_report=start
    while time.time()-start < time_budget:
        it+=1
        frac = (time.time()-start)/time_budget
        T = start_temp * ((end_temp/start_temp) ** frac)
        cand_sq = random_neighbor(current_sq)
        sc, plain, aff = score_square_with_affine_search(cipher, cand_sq)
        delta = sc - current_score
        accept=False
        if delta>0: accept=True
        else:
            try:
                if math.exp(delta / max(T,1e-12)) > random.random(): accept=True
            except OverflowError:
                accept=False
        if accept:
            current_sq=cand_sq; current_score=sc; current_plain=plain; current_aff=aff
            if sc>best_score:
                best_score=sc; best_sq=current_sq[:]; best_plain=plain; best_aff=aff
        if it%1500==0 and random.random()<0.08:
            new_init=list(ALPHABET); random.shuffle(new_init)
            sc2,p2,a2 = score_square_with_affine_search(cipher,new_init)
            if sc2>current_score: current_sq=new_init; current_score=sc2; current_plain=p2; current_aff=a2
        if verbose and time.time()-last_report>3.0:
            last_report = time.time(); print(f"[anneal] elapsed={time.time()-start:.1f}s best_score={best_score:.2f} best_aff={best_aff}")
    return best_sq, best_plain, best_aff, best_score

# -------------------- success heuristic --------------------

def is_successful_plain(pt, score_threshold=100.0):
    if pt is None: return False
    sc = english_score(pt)
    # success if high score or contains common words
    if sc >= score_threshold: return True
    up = pt.upper()
    common_hits = sum(1 for w in COMMON_WORDS if w in up)
    return common_hits >= 2

# -------------------- CLI and orchestration --------------------

def matrix_display(sq):
    rows = [sq[i*5:(i+1)*5] for i in range(5)]
    return '\n'.join(' '.join(row) for row in rows)


def parse_args():
    p = argparse.ArgumentParser(description='Affine->Playfair integrated attack')
    p.add_argument('--ciphertext', help='Ciphertext string (or use --infile)')
    p.add_argument('--infile', help='File containing ciphertext')
    p.add_argument('--time-budget', type=float, default=20.0, help='Seconds per annealing run')
    p.add_argument('--runs', type=int, default=3, help='Number of independent annealing runs to estimate success rate')
    p.add_argument('--seed-keys', nargs='*', help='Optional list of seed key phrases to prefer')
    p.add_argument('--verbose', action='store_true')
    p.add_argument('--score-threshold', type=float, default=100.0, help='English score threshold for success heuristic')
    return p.parse_args()


def main():
    args = parse_args()
    if not args.ciphertext and not args.infile:
        print('Provide --ciphertext or --infile', file=sys.stderr); sys.exit(2)
    if args.infile:
        with open(args.infile,'r',encoding='utf-8') as f: cipher = f.read()
    else:
        cipher = args.ciphertext
    cipher = sanitize(cipher)
    runs = max(1, args.runs)
    results = []
    start_all = time.time()
    for i in range(runs):
        # vary RNG seed per run for diversity
        random.seed(time.time() + i*7919)
        sq, plain, aff, sc = simulated_anneal_square(cipher, time_budget=args.time_budget, seed_keys=args.seed_keys, verbose=args.verbose)
        results.append((sq, plain, aff, sc))
        if args.verbose:
            print(f"run {i+1}/{runs} score={sc:.2f} aff={aff}")
    # pick best by score
    results.sort(key=lambda x: x[3], reverse=True)
    best_sq, best_plain, best_aff, best_score = results[0]
    # compute heuristic success rate
    successes = sum(1 for _,pt,_,_ in results if is_successful_plain(pt, score_threshold=args.score_threshold))
    success_rate = successes / runs
    # output
    print("\n=== Attack summary ===")
    print(f"Total runs: {runs}, Time per run: {args.time_budget}s, Total elapsed: {time.time()-start_all:.1f}s")
    print(f"Estimated success rate (heuristic): {success_rate*100:.1f}% ({successes}/{runs})")
    print(f"Best score: {best_score:.2f}")
    print("\nGuessed Affine key (a,b):", best_aff)
    print("\nGuessed Playfair square (5x5 matrix):\n")
    print(matrix_display(best_sq))
    print("\nRecovered plaintext (first 1000 chars):\n")
    print(best_plain[:1000] if best_plain else "<none>")
    print("\nNotes: success-rate is heuristic (no ground-truth). Increase --time-budget and --runs for better results.")

if __name__=='__main__':
    main()
