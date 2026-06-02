#!/usr/bin/env python3
"""
dca_format.py — Phase B: convert raw Frida traces to a CPA-ready dataset.

Input  (pulled from device):
  traces/trace_NNNN.json   — one per encryption, produced by DCA_Tracer.js
  traces/plaintexts.json   — [{idx, pt:[16 bytes], ct:[16 bytes]}, ...]

Output (in --out-dir):
  samples.bin    — float32 little-endian, shape (N, T), row-major
  plains.bin     — uint8, shape (N, 16)
  ciphers.bin    — uint8, shape (N, 16)

Feed the result to dca_cpa.py:
  python3 dca_cpa.py --dir ./dca_out

Each trace record is [insOff, accOff, size, val, isWrite]; the `val` column is
the leakage sample (the raw .data memory value), which is what CPA correlates
against the key hypotheses.

Usage:
  python3 dca_format.py --traces-dir ./traces --out-dir ./dca_out

Requirements:
  pip install numpy tqdm
"""

import argparse
import json
import sys
from pathlib import Path

import numpy as np
from tqdm import tqdm


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def align_traces(raw_traces, val_col: int, strategy: str = "trim") -> np.ndarray:
    """
    Convert variable-length raw trace lists to a fixed (N, T) float32 matrix.

    strategy:
      "trim" — truncate all traces to the length of the shortest one.
               Safe but loses data from longer traces.
      "pad"  — zero-pad shorter traces to the longest length.
               Keeps all data but adds zeros that dilute correlation.

    The val column (default index 3) of each record is the leakage sample:
    the raw memory value read/written during the .data access, a direct proxy
    for the (possibly encoded) intermediate AES state CPA needs.
    """
    signals = [np.array([r[val_col] & 0xff for r in trace], dtype=np.float32)
               for trace in raw_traces]

    lengths = [len(s) for s in signals]
    print(f"[*] trace lengths: min={min(lengths)}  max={max(lengths)}  mean={np.mean(lengths):.0f}")

    if strategy == "trim":
        T = min(lengths)
        print(f"[*] trimming all traces to {T} samples")
        matrix = np.stack([s[:T] for s in signals])
    elif strategy == "pad":
        T = max(lengths)
        print(f"[*] padding all traces to {T} samples")
        matrix = np.zeros((len(signals), T), dtype=np.float32)
        for i, s in enumerate(signals):
            matrix[i, :len(s)] = s
    else:
        raise ValueError(f"Unknown alignment strategy: {strategy}")

    return matrix


def normalise(matrix: np.ndarray) -> np.ndarray:
    """
    Per-sample (column-wise) z-score normalisation.
    Removes DC offset differences between runs caused by QBDI scheduling jitter.
    """
    mu  = matrix.mean(axis=0, keepdims=True)
    std = matrix.std(axis=0, keepdims=True)
    std[std == 0] = 1.0   # avoid divide-by-zero on constant columns
    return (matrix - mu) / std


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description="Format Frida DCA traces for dca_cpa.py")
    ap.add_argument("--traces-dir", default="./traces",
                    help="Directory containing trace_NNNN.json and plaintexts.json")
    ap.add_argument("--out-dir",    default="./dca_out",
                    help="Output directory for the CPA dataset")
    ap.add_argument("--align",      default="trim", choices=["trim", "pad"],
                    help="Trace alignment strategy (default: trim)")
    ap.add_argument("--no-norm",    action="store_true",
                    help="Skip z-score normalisation")
    ap.add_argument("--val-col",    type=int, default=3,
                    help="Column index of the leakage sample in each record (default: 3 = val)")
    ap.add_argument("--write-filter", action="store_true",
                    help="Keep only WRITE accesses (col 4 == 1).")
    ap.add_argument("--read-filter",  action="store_true",
                    help="Keep only READ accesses (col 4 == 0).")
    args = ap.parse_args()

    traces_dir = Path(args.traces_dir)
    out_dir    = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # ---- load plaintexts metadata ----
    pt_file = traces_dir / "plaintexts.json"
    if not pt_file.exists():
        sys.exit(f"[!] plaintexts.json not found in {traces_dir}")
    metadata = json.loads(pt_file.read_bytes())
    idx_to_meta = {m["idx"]: m for m in metadata}
    print(f"[*] loaded metadata for {len(metadata)} traces")

    # ---- discover trace files ----
    trace_files = sorted(traces_dir.glob("trace_????.json"))
    if not trace_files:
        sys.exit(f"[!] no trace_NNNN.json files found in {traces_dir}")
    print(f"[*] found {len(trace_files)} trace files")

    # ---- load and filter each trace ----
    raw_traces, plains, ciphers = [], [], []

    for tf in tqdm(trace_files, desc="loading traces"):
        idx = int(tf.stem.split("_")[1])
        if idx not in idx_to_meta:
            print(f"[!] no metadata for {tf.name}, skipping")
            continue
        meta = idx_to_meta[idx]

        records = json.loads(tf.read_bytes())

        if args.write_filter:
            records = [r for r in records if r[4] == 1]
        elif args.read_filter:
            records = [r for r in records if r[4] == 0]

        if not records:
            print(f"[!] empty trace after filter: {tf.name}, skipping")
            continue

        raw_traces.append(records)
        plains.append(meta["pt"])
        ciphers.append(meta["ct"])

    N = len(raw_traces)
    if N == 0:
        sys.exit("[!] no usable traces after filtering")
    print(f"[*] {N} usable traces")

    # ---- align to fixed-length matrix ----
    matrix = align_traces(raw_traces, args.val_col, strategy=args.align)   # (N, T)

    if not args.no_norm:
        print("[*] applying per-sample z-score normalisation")
        matrix = normalise(matrix)

    T = matrix.shape[1]
    print(f"[*] final matrix shape: {N} traces x {T} samples")

    # ---- write outputs ----
    samples_path = out_dir / "samples.bin"
    matrix.astype(np.float32).tofile(samples_path)
    print(f"[+] wrote {samples_path}  ({samples_path.stat().st_size // 1024} KB)")

    np.array(plains,  dtype=np.uint8).tofile(out_dir / "plains.bin")
    np.array(ciphers, dtype=np.uint8).tofile(out_dir / "ciphers.bin")
    print(f"[+] wrote plains.bin and ciphers.bin")

    print()
    print("=" * 60)
    print("Next step — recover the key:")
    print(f"  python3 dca_cpa.py --dir {out_dir}")
    print()
    print("If too many bytes are uncertain, try:")
    print("  1. Collect more traces (increase N_TRACES in DCA_Tracer.js)")
    print("  2. --write-filter or --read-filter to isolate the signal")
    print("  3. --align pad (if traces have very different lengths)")
    print("=" * 60)


if __name__ == "__main__":
    main()