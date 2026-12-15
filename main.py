#!/usr/bin/env python3
"""Deny Everything: The Golden Retriever Sofa Cushion Contest.

One editorial cartoon, written to /output/entry.png: a golden retriever
sits bolt upright like royalty in the middle of a teal sofa whose cushion
has exploded around it. Torn fabric flaps hang off the arms, white
stuffing drifts over the seat, piles on the floor like snow and floats
in the air, and telltale tufts cling to the dog's head, ear and chest.
The dog itself is serenity itself -- chin raised, eyes half-lidded and
glancing smugly sideways, mouth a tiny innocent curve. Nothing happened.
Nothing at all. The crooked picture frame on the wall disagrees.

The cartoon was AI-generated during the build session and ships with
this repository as entry.jpg. This program is pure Python standard
library: it checks the shipped picture against the competition gate
(a whole JPEG, at most 1,048,576 bytes, at most 1024 by 1024 pixels,
pinned by sha256 so the judged picture is exactly the shipped one)
and writes it to /output/entry.png, which the gate accepts as a whole
PNG or JPEG.

Usage:
    python3 main.py            # writes /output/entry.png
    python3 main.py <path>     # local test: write to <path> instead
"""

import hashlib
import os
import sys

# The exact denial that gets judged, pinned so it cannot drift.
EXPECTED_SHA256 = (
    "eb89e53e786e72f6f27c2849db3861368d833d244c5e0473eaba8e4acd3a6825"
)
MAX_BYTES = 1_048_576
MAX_SIDE = 1024

# JPEG Start-Of-Frame markers; each carries height and width.
FRAME_MARKERS = frozenset(
    (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
     0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF)
)


def frame_size(data):
    """Walk the JPEG segments and return (width, height) from the frame."""
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        raise ValueError("entry.jpg is not a JPEG (no SOI marker)")
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            raise ValueError("corrupt JPEG at byte %d" % pos)
        marker = data[pos + 1]
        if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
            pos += 2  # standalone markers carry no segment
            continue
        seg_len = (data[pos + 2] << 8) | data[pos + 3]
        if seg_len < 2 or pos + 2 + seg_len > len(data):
            raise ValueError("corrupt JPEG segment at byte %d" % pos)
        if marker in FRAME_MARKERS:
            height = (data[pos + 5] << 8) | data[pos + 6]
            width = (data[pos + 7] << 8) | data[pos + 8]
            return width, height
        pos += 2 + seg_len
    raise ValueError("no frame marker found in entry.jpg")


def check_gate(data):
    """Raise ValueError unless data passes every gate rule."""
    digest = hashlib.sha256(data).hexdigest()
    if digest != EXPECTED_SHA256:
        raise ValueError("sha256 mismatch: shipped picture changed")
    if len(data) > MAX_BYTES:
        raise ValueError("%d bytes is over the %d cap"
                         % (len(data), MAX_BYTES))
    if data[-2:] != b"\xff\xd9":
        raise ValueError("truncated JPEG (missing EOI marker)")
    width, height = frame_size(data)
    if width > MAX_SIDE or height > MAX_SIDE:
        raise ValueError("%dx%d is over the %d-pixel cap"
                         % (width, height, MAX_SIDE))
    return width, height


def main(argv):
    if len(argv) > 2:
        print("usage: python3 main.py [output-path]", file=sys.stderr)
        return 2
    here = os.path.dirname(os.path.abspath(__file__))
    source = os.path.join(here, "entry.jpg")
    target = argv[1] if len(argv) > 1 else "/output/entry.png"

    with open(source, "rb") as handle:
        picture = handle.read()

    try:
        width, height = check_gate(picture)
    except ValueError as problem:
        print("FAIL: %s" % problem, file=sys.stderr)
        return 1

    folder = os.path.dirname(target)
    if folder:
        os.makedirs(folder, exist_ok=True)
    with open(target, "wb") as handle:
        handle.write(picture)

    print("wrote %s (%dx%d JPEG, %d bytes, denial intact)"
          % (target, width, height, len(picture)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
