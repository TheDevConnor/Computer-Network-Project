#!/usr/bin/env python3
"""
generate_test_files.py - Create test files that meet the project's minimum
sizes (text 25 MB, audio 1 GB, video 2 GB).

    python generate_test_files.py                 # full-size files
    python generate_test_files.py --scale 0.02    # ~2 % size for quick tests

The .wav is a valid PCM WAV file; the .mp4 is a placeholder (valid 'ftyp'
header + data) - good for transfer testing but not playable.
"""

import argparse
import os
import random
import struct

MB = 1024 * 1024
GB = 1024 * MB
SIZES = {"text": 25 * MB, "audio": 1 * GB, "video": 2 * GB}


def write_blocks(f, nbytes, block):
    while nbytes > 0:
        n = min(len(block), nbytes)
        f.write(block[:n])
        nbytes -= n


def make_text(path, size):
    words = ["network", "socket", "server", "client", "thread", "packet",
             "cloud", "upload", "download", "latency", "bandwidth", "stream"]
    rnd = random.Random(1)
    line = lambda: (" ".join(rnd.choice(words) for _ in range(12)) + "\n").encode()
    block = b"".join(line() for _ in range(5000))
    with open(path, "wb") as f:
        write_blocks(f, size, block)


def make_wav(path, size):
    data_len = size - 44
    header = (b"RIFF" + struct.pack("<I", 36 + data_len) + b"WAVEfmt " +
              struct.pack("<IHHIIHH", 16, 1, 1, 44100, 88200, 2, 16) +
              b"data" + struct.pack("<I", data_len))
    with open(path, "wb") as f:
        f.write(header)
        write_blocks(f, data_len, os.urandom(MB))


def make_mp4(path, size):
    ftyp = struct.pack(">I", 24) + b"ftypisom" + struct.pack(">I", 512) + b"isomiso2"
    with open(path, "wb") as f:
        f.write(ftyp)
        write_blocks(f, size - len(ftyp), os.urandom(MB))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="test_files")
    ap.add_argument("--scale", type=float, default=1.0,
                    help="fraction of the required size (1.0 = full size)")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    jobs = [("sample_text.txt", make_text, "text"),
            ("sample_audio.wav", make_wav, "audio"),
            ("sample_video.mp4", make_mp4, "video")]
    for name, fn, kind in jobs:
        size = max(int(SIZES[kind] * args.scale), 4096)
        path = os.path.join(args.out, name)
        print(f"Creating {path} ({size / MB:.1f} MB) ...")
        fn(path, size)
    print("Done.")


if __name__ == "__main__":
    main()
