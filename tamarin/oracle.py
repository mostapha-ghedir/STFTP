#!/usr/bin/env python3
"""Goal ranking for tamarin-prover --heuristic=O: avoid Diffie-Hellman case splits.
Reads "<n>: <goal>" lines on stdin, prints goal numbers, best first."""
import sys, re
RANK = [
    (r"^(KeysS|KeysC|ErrorSent|ClientGotError|Sealed|ClientProof)\(", 0),
    (r"^Server1\(|^CRead\(|^CWrite\(|^SRead\(|^SWrite\(", 1),
    (r"!KU\( senc\(", 2),
    (r"~ec|~es|~psk|Fr\(", 3),
    (r"!KU\( h\(", 6),
    (r"\^", 8),
    (r"!KU\(", 7),
]
out = []
for line in sys.stdin:
    m = re.match(r"(\d+):\s*(.*)", line.strip())
    if not m:
        continue
    n, g = int(m.group(1)), m.group(2)
    r = 5
    for pat, v in RANK:
        if re.search(pat, g):
            r = v
            break
    out.append((r, n))
for _, n in sorted(out):
    print(n)
