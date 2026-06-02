#!/usr/bin/env python3

import itertools
import sys
from pathlib import Path

import numpy as np

try:
    from Crypto.Cipher import AES
    HAVE_AES = True
except ImportError:
    HAVE_AES = False

# ── config ────────────────────────────────────────────────
DATA_DIR   = Path("./dca_out")
MARGIN     = 0.05
TOPN       = 8
MAX_COMBOS = 50_000_000
KNOWN_KEY  = None        # set to last-round key hex string for rank diagnostics
# ─────────────────────────────────────────────────────────

SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16"
)
INVSBOX = np.zeros(256, dtype=np.int64)
for _i, _v in enumerate(SBOX):
    INVSBOX[_v] = _i

HW = np.array([bin(x).count("1") for x in range(256)], dtype=np.float64)


def _xt(a):
    a <<= 1
    return (a ^ 0x11b) & 0xff if a & 0x100 else a


def reverse_key_schedule(last_round_key: bytes, rounds: int = 10) -> bytes:
    W = [None] * 44
    for i in range(4):
        W[40 + i] = list(last_round_key[i * 4: i * 4 + 4])
    rcon, rc = [], 1
    for _ in range(rounds):
        rcon.append(rc); rc = _xt(rc)
    for i in range(43, 3, -1):
        if i % 4 != 0:
            W[i - 4] = [W[i][j] ^ W[i - 1][j] for j in range(4)]
        else:
            t = W[i - 1][1:] + W[i - 1][:1]
            t = [SBOX[x] for x in t]
            t[0] ^= rcon[i // 4 - 1]
            W[i - 4] = [W[i][j] ^ t[j] for j in range(4)]
    return bytes(b for i in range(4) for b in W[i])


def model_hw_invsbox(ct, k):
    return HW[INVSBOX[np.bitwise_xor(ct, k)]]

def model_hw_addroundkey(ct, k):
    return HW[np.bitwise_xor(ct, k)]

def model_hd_ct(ct, k):
    v = INVSBOX[np.bitwise_xor(ct, k)]
    return HW[np.bitwise_xor(v.astype(np.int64), ct)]

def _bit_model(bitpos):
    def f(ct, k):
        v = INVSBOX[np.bitwise_xor(ct, k)]
        return ((v >> bitpos) & 1).astype(np.float64)
    return f

ALT_MODELS = [
    ("HW(ct^k)",       model_hw_addroundkey),
    ("HD(InvSbox,ct)", model_hd_ct),
    *[(f"bit{b} InvSbox", _bit_model(b)) for b in range(8)],
]


def load_data():
    ciphers = np.frombuffer((DATA_DIR / "ciphers.bin").read_bytes(), dtype=np.uint8)
    if ciphers.size % 16:
        sys.exit(f"[!] ciphers.bin size not a multiple of 16")
    N = ciphers.size // 16
    ciphers = ciphers.reshape(N, 16)

    raw = np.fromfile(DATA_DIR / "samples.bin", dtype=np.float32)
    if raw.size % N:
        sys.exit(f"[!] samples.bin size not divisible by N={N}")
    samples = raw.reshape(N, raw.size // N)

    plains = None
    plains_path = DATA_DIR / "plains.bin"
    if plains_path.exists():
        p = np.frombuffer(plains_path.read_bytes(), dtype=np.uint8)
        if p.size == N * 16:
            plains = p.reshape(N, 16)
        else:
            print(f"[!] plains.bin size mismatch — oracle disabled")
    else:
        print("[!] plains.bin not found — oracle disabled")

    print(f"[*] loaded {N} traces x {samples.shape[1]} samples")
    return samples, ciphers, plains, N


def precompute(samples):
    M    = samples.astype(np.float64)
    Mc   = M - M.mean(axis=0, keepdims=True)
    Mstd = M.std(axis=0)
    Mstd[Mstd < 1e-12] = 1e-12
    return Mc, Mstd


def cpa_byte(ct_col, Mc, Mstd, model):
    scores = np.zeros(256)
    for k in range(256):
        hyp = model(ct_col, k)
        hstd = hyp.std()
        if hstd < 1e-12:
            continue
        hyp_c = hyp - hyp.mean()
        corr = (Mc * hyp_c[:, None]).mean(axis=0) / (Mstd * hstd)
        scores[k] = np.abs(corr).max()
    return np.argsort(-scores), scores


def verify_key(rk10: bytes, plains, ciphers) -> bool:
    if not HAVE_AES or plains is None:
        return False
    master = reverse_key_schedule(rk10, 10)
    return AES.new(master, AES.MODE_ECB).encrypt(plains[0].tobytes()) == ciphers[0].tobytes()


def main():
    samples, ciphers, plains, N = load_data()
    Mc, Mstd = precompute(samples)

    print(f"\n[*] PRIMARY CPA: HW(InvSbox[ct XOR k])  —  {N} traces\n")

    rankings  = [None] * 16
    scores    = [None] * 16
    cand_sets = [None] * 16
    trusted, uncertain = [], []

    for bp in range(16):
        order, sc = cpa_byte(ciphers[:, bp].astype(np.int64), Mc, Mstd, model_hw_invsbox)
        rankings[bp] = order
        scores[bp]   = sc
        margin = sc[order[0]] - sc[order[1]]
        tag    = "trusted" if margin >= MARGIN else "UNCERTAIN"
        (trusted if margin >= MARGIN else uncertain).append(bp)
        cand_sets[bp] = [int(order[0])] if margin >= MARGIN else [int(c) for c in order[:TOPN]]
        print(f"  byte {bp:2d}: 0x{order[0]:02x}  corr={sc[order[0]]:.3f}  margin={margin:.3f}  [{tag}]")

    print(f"\n[*] {len(trusted)} trusted  {len(uncertain)} uncertain: {uncertain}")

    resolved_by_alt = {}
    if uncertain:
        print("\n[*] retrying alternative models on uncertain bytes:")

    for bp in uncertain:
        ct_col   = ciphers[:, bp].astype(np.int64)
        best_alt = None
        for name, model in ALT_MODELS:
            order, sc = cpa_byte(ct_col, Mc, Mstd, model)
            margin    = sc[order[0]] - sc[order[1]]
            note      = "  <-- confident" if margin >= MARGIN else ""
            print(f"    byte {bp:2d} [{name}] top=0x{order[0]:02x}  corr={sc[order[0]]:.3f}  margin={margin:.3f}{note}")
            if best_alt is None or margin > best_alt[2]:
                best_alt = (name, int(order[0]), margin, sc[order[0]])

        if best_alt and best_alt[2] >= MARGIN:
            resolved_by_alt[bp] = best_alt[1]
            cand_sets[bp] = [best_alt[1]]
            print(f"    byte {bp:2d}: RESOLVED by {best_alt[0]} -> 0x{best_alt[1]:02x}  "
                  f"(corr {best_alt[3]:.3f}  margin {best_alt[2]:.3f})")
        else:
            print(f"    byte {bp:2d}: no confident alt model — keeping top-{TOPN} for brute force")

    if KNOWN_KEY:
        known = bytes.fromhex(KNOWN_KEY.replace(" ", ""))
        if len(known) == 16:
            print("\n[*] rank diagnostics against known key:")
            for bp in range(16):
                rank  = int(np.where(rankings[bp] == known[bp])[0][0]) + 1
                inset = "in" if known[bp] in cand_sets[bp] else "NOT in"
                print(f"    byte {bp:2d}: 0x{known[bp]:02x}  rank {rank:>3}  "
                      f"({inset} candidate set  |set|={len(cand_sets[bp])})")

    base = bytearray(int(rankings[bp][0]) for bp in range(16))
    for bp, val in resolved_by_alt.items():
        base[bp] = val

    if not HAVE_AES or plains is None:
        rk10 = bytes(base)
        print(f"\n[~] UNVERIFIED last round key : {rk10.hex()}")
        print(f"[~] UNVERIFIED master key     : {reverse_key_schedule(rk10).hex()}")
        print("[i] install pycryptodome and provide plains.bin to verify.")
        return

    bf_bytes = [bp for bp in uncertain if bp not in resolved_by_alt]
    search   = [cand_sets[bp] for bp in bf_bytes]
    combos   = 1
    for s in search:
        combos *= len(s)

    if resolved_by_alt:
        print(f"\n[*] {len(resolved_by_alt)} byte(s) resolved by alt models: "
              + ", ".join(f"{bp}->0x{v:02x}" for bp, v in sorted(resolved_by_alt.items())))

    print(f"[*] brute-force space: {' x '.join(str(len(s)) for s in search) or '1'} = {combos:,} combinations")

    if combos > MAX_COMBOS:
        print(f"[!] {combos:,} exceeds MAX_COMBOS={MAX_COMBOS:,} — increase TOPN or collect more traces.")
        return

    found, tried = None, 0
    for combo in itertools.product(*search) if search else [()]:
        for idx, bp in enumerate(bf_bytes):
            base[bp] = combo[idx]
        tried += 1
        if verify_key(bytes(base), plains, ciphers):
            found = bytes(base)
            break

    print(f"[*] tested {tried:,} candidate keys")

    if found is None:
        print(f"\n[!] key not found — increase TOPN or collect more traces.")
        return

    master = reverse_key_schedule(found, 10)
    print("\n" + "=" * 58)
    print("[+] KEY RECOVERED AND VERIFIED  (AES-ECB encrypt(PT) == CT)")
    print("=" * 58)
    print(f"[+] last round key  : {found.hex()}")
    print(f"[+] master key hex  : {master.hex()}")
    if all(32 <= b < 127 for b in master):
        print(f"[+] master key ascii: {master.decode()}")
    else:
        print("[+] master key is binary — VERIFIED correct")


if __name__ == "__main__":
    main()