"""Shannon entropy and simple file-type checks for CarveHawk."""

import math
from collections import Counter

# Entropy at or above this value is flagged HIGH: the data looks
# compressed or encrypted rather than plain content.
HIGH_ENTROPY_THRESHOLD = 7.5


def shannon_entropy(data: bytes) -> float:
    """Return the Shannon entropy of data in bits per byte (0.0-8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def entropy_flag(entropy: float) -> str:
    """Return a short flag for an entropy value."""
    if entropy >= HIGH_ENTROPY_THRESHOLD:
        return "HIGH"
    if entropy >= 6.0:
        return "MEDIUM"
    return "LOW"


def is_mostly_printable(data: bytes, sample_size: int = 4096) -> bool:
    """Check whether a sample of data is mostly printable ASCII text."""
    if not data:
        return False
    sample = data[:sample_size]
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b <= 126)
    return printable / len(sample) >= 0.95
