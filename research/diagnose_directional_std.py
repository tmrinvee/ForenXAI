#!/usr/bin/env python3
"""Research-only diagnostic of the directional length standard-deviation convention.

Never use the resulting CSV for training, application inference, or evidence.
The source extractor uses population standard deviation; the Java prototype's
directional statistics use the sample convention. This transformation changes
only these two fields and does not resolve any other incompatibility.
"""
from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np
import pandas as pd


FIELDS = (("Total Fwd Packet", "Fwd Packet Length Std"),
          ("Total Bwd packets", "Bwd Packet Length Std"))


def candidate(frame: pd.DataFrame) -> pd.DataFrame:
    """Convert population std to sample std from per-direction packet counts."""
    result = frame.copy(deep=True)
    for count_name, std_name in FIELDS:
        if count_name not in frame or std_name not in frame:
            raise ValueError(f"Missing {count_name} or {std_name}")
        n = pd.to_numeric(frame[count_name], errors="raise").to_numpy(dtype=float)
        std = pd.to_numeric(frame[std_name], errors="raise").to_numpy(dtype=float)
        if (not np.isfinite(n).all() or not np.isfinite(std).all()
                or (n < 0).any() or (n != np.floor(n)).any() or (std < 0).any()):
            raise ValueError("Counts must be nonnegative integers and deviations finite and nonnegative")
        if ((n <= 1) & (std != 0)).any():
            raise ValueError("A zero/one-packet direction must have zero population deviation")
        converted = np.zeros_like(std)
        mask = n > 1
        converted[mask] = std[mask] * np.sqrt(n[mask] / (n[mask] - 1))
        result[std_name] = converted
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.input.resolve() == args.output.resolve():
        parser.error("input and output must be different")
    frame = pd.read_csv(args.input)
    converted = candidate(frame)
    with args.output.open("x", encoding="utf-8", newline="") as handle:
        converted.to_csv(handle, index=False)
    print(f"Diagnostic only; wrote {len(converted)} rows to {args.output}")


if __name__ == "__main__":
    main()
