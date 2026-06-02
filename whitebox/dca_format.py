#!/usr/bin/env python3

import json
import sys
from pathlib import Path

import numpy as np
from tqdm import tqdm


def align_traces(raw_traces, val_col: int, strategy: str = "trim") -> np.ndarray:
    signals = [np.array([r[val_col] & 0xff for r in trace], dtype=np.float32)
               for trace in raw_traces]
    lengths = [len(s) for s in signals]
    print(f"[*] trace lengths: min={min(lengths)}  max={max(lengths)}  mean={np.mean(lengths):.0f}")

    if strategy == "trim":
        T = min(lengths)
        print(f"[*] trimming all traces to {T} samples")
        return np.stack([s[:T] for s in signals])

    T = max(lengths)
    print(f"[*] padding all traces to {T} samples")
    matrix = np.zeros((len(signals), T), dtype=np.float32)
    for i, s in enumerate(signals):
        matrix[i, :len(s)] = s
    return matrix


def normalise(matrix: np.ndarray) -> np.ndarray:
    mu  = matrix.mean(axis=0, keepdims=True)
    std = matrix.std(axis=0, keepdims=True)
    std[std == 0] = 1.0
    return (matrix - mu) / std


def main():
    TRACES_DIR = Path("./traces")
    OUT_DIR    = Path("./dca_out")
    ALIGN      = "trim"    # "trim" | "pad"
    NORMALISE  = True
    VAL_COL    = 3
    READ_ONLY  = True      # True = reads only | False = all accesses

    OUT_DIR.mkdir(parents=True, exist_ok=True)

    pt_file = TRACES_DIR / "plaintexts.json"
    if not pt_file.exists():
        sys.exit(f"[!] plaintexts.json not found in {TRACES_DIR}")

    metadata    = json.loads(pt_file.read_bytes())
    idx_to_meta = {m["idx"]: m for m in metadata}
    print(f"[*] loaded metadata for {len(metadata)} traces")

    trace_files = sorted(TRACES_DIR.glob("trace_????.json"))
    if not trace_files:
        sys.exit(f"[!] no trace files found in {TRACES_DIR}")
    print(f"[*] found {len(trace_files)} trace files")

    raw_traces, plains, ciphers = [], [], []

    for tf in tqdm(trace_files, desc="loading traces"):
        idx = int(tf.stem.split("_")[1])
        if idx not in idx_to_meta:
            print(f"[!] no metadata for {tf.name}, skipping")
            continue

        records = json.loads(tf.read_bytes())

        if READ_ONLY:
            records = [r for r in records if r[4] == 0]

        if not records:
            print(f"[!] empty trace after filter: {tf.name}, skipping")
            continue

        meta = idx_to_meta[idx]
        raw_traces.append(records)
        plains.append(meta["pt"])
        ciphers.append(meta["ct"])

    N = len(raw_traces)
    if N == 0:
        sys.exit("[!] no usable traces after filtering")
    print(f"[*] {N} usable traces")

    matrix = align_traces(raw_traces, VAL_COL, strategy=ALIGN)

    if NORMALISE:
        print("[*] applying z-score normalisation")
        matrix = normalise(matrix)

    T = matrix.shape[1]
    print(f"[*] final matrix: {N} traces x {T} samples")

    matrix.astype(np.float32).tofile(OUT_DIR / "samples.bin")
    np.array(plains,  dtype=np.uint8).tofile(OUT_DIR / "plains.bin")
    np.array(ciphers, dtype=np.uint8).tofile(OUT_DIR / "ciphers.bin")
    print(f"[+] wrote samples.bin  plains.bin  ciphers.bin  →  {OUT_DIR}")


if __name__ == "__main__":
    main()