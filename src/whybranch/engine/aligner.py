"""Fast hierarchical anchor-guided sequence aligner (Patience LIS + SequenceMatcher).

Handles traces from 10 steps to 500,000+ steps cleanly:
  1. O(N) common prefix & suffix trimming.
  2. Patience Diff unique-token Longest Increasing Subsequence (LIS) anchoring.
  3. Unique k-gram (k=3) anchoring fallback for large repetitive regions.
  4. Exact SequenceMatcher alignment on bounded local gaps.
"""

from __future__ import annotations

from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass
from difflib import SequenceMatcher


@dataclass(slots=True)
class AlignOp:
    """An alignment operation across two folded-unit sequences."""

    tag: str  # "equal" | "replace" | "delete" | "insert"
    a0: int
    a1: int
    b0: int
    b1: int


def _lis_pairs(pairs: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Return longest increasing subsequence by second element (b_idx) in O(M log M)."""
    if not pairs:
        return []
    # pairs are already sorted by a_idx ascending
    tails_b: list[int] = []
    tails_pos: list[int] = []
    prev = [-1] * len(pairs)

    for idx, (_ai, bi) in enumerate(pairs):
        pos = bisect_left(tails_b, bi)
        if pos == len(tails_b):
            tails_b.append(bi)
            tails_pos.append(idx)
        else:
            tails_b[pos] = bi
            tails_pos[pos] = idx
        if pos > 0:
            prev[idx] = tails_pos[pos - 1]

    res: list[tuple[int, int]] = []
    cur = tails_pos[-1]
    while cur != -1:
        res.append(pairs[cur])
        cur = prev[cur]
    res.reverse()
    return res


def _unique_anchors(
    seq_a: list[int], a0: int, a1: int, seq_b: list[int], b0: int, b1: int
) -> list[tuple[int, int]]:
    """Find LIS of tokens occurring exactly once in A[a0:a1] and once in B[b0:b1]."""
    pos_a: dict[int, int] = {}
    for i in range(a0, a1):
        k = seq_a[i]
        if k in pos_a:
            pos_a[k] = -1
        else:
            pos_a[k] = i

    pos_b: dict[int, int] = {}
    for j in range(b0, b1):
        k = seq_b[j]
        if k not in pos_a or pos_a[k] == -1:
            continue
        if k in pos_b:
            pos_b[k] = -1
        else:
            pos_b[k] = j

    pairs: list[tuple[int, int]] = []
    for k, bi in pos_b.items():
        if bi != -1:
            pairs.append((pos_a[k], bi))
    pairs.sort(key=lambda p: p[0])
    return _lis_pairs(pairs)


def _kgram_anchors(
    seq_a: list[int], a0: int, a1: int, seq_b: list[int], b0: int, b1: int, k: int = 3
) -> list[tuple[int, int]]:
    """Find LIS of unique k-gram windows when single-token unique anchors are sparse."""
    if (a1 - a0) < k or (b1 - b0) < k:
        return []
    pos_a: dict[tuple[int, ...], int] = {}
    for i in range(a0, a1 - k + 1):
        gram = tuple(seq_a[i : i + k])
        if gram in pos_a:
            pos_a[gram] = -1
        else:
            pos_a[gram] = i

    pos_b: dict[tuple[int, ...], int] = {}
    for j in range(b0, b1 - k + 1):
        gram = tuple(seq_b[j : j + k])
        if gram not in pos_a or pos_a[gram] == -1:
            continue
        if gram in pos_b:
            pos_b[gram] = -1
        else:
            pos_b[gram] = j

    pairs = [(pos_a[g], bi) for g, bi in pos_b.items() if bi != -1]
    pairs.sort(key=lambda p: p[0])
    return _lis_pairs(pairs)


def _align_range(
    seq_a: list[int],
    a0: int,
    a1: int,
    seq_b: list[int],
    b0: int,
    b1: int,
    out: list[AlignOp],
    depth: int = 0,
) -> None:
    # Step 1: Trim common prefix
    pre = 0
    max_pre = min(a1 - a0, b1 - b0)
    while pre < max_pre and seq_a[a0 + pre] == seq_b[b0 + pre]:
        pre += 1
    if pre > 0:
        out.append(AlignOp("equal", a0, a0 + pre, b0, b0 + pre))
        a0 += pre
        b0 += pre

    # Step 2: Trim common suffix
    suf = 0
    max_suf = min(a1 - a0, b1 - b0)
    while suf < max_suf and seq_a[a1 - 1 - suf] == seq_b[b1 - 1 - suf]:
        suf += 1
    suf_a0, suf_b0 = a1 - suf, b1 - suf
    a1 -= suf
    b1 -= suf

    len_a = a1 - a0
    len_b = b1 - b0

    if len_a == 0 and len_b == 0:
        pass
    elif len_a == 0:
        out.append(AlignOp("insert", a0, a0, b0, b1))
    elif len_b == 0:
        out.append(AlignOp("delete", a0, a1, b0, b0))
    elif max(len_a, len_b) <= 1500:
        # Optimal local alignment via SequenceMatcher (with autojunk disabled!)
        sm = SequenceMatcher(None, seq_a[a0:a1], seq_b[b0:b1], autojunk=False)
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            out.append(AlignOp(tag, a0 + i1, a0 + i2, b0 + j1, b0 + j2))
    else:
        # Large region: use Patience unique anchors, then 3-gram anchors
        anchors = _unique_anchors(seq_a, a0, a1, seq_b, b0, b1) if depth < 8 else []
        if not anchors and depth < 8:
            anchors = _kgram_anchors(seq_a, a0, a1, seq_b, b0, b1, k=3)

        if anchors:
            cur_a, cur_b = a0, b0
            for anc_a, anc_b in anchors:
                if anc_a < cur_a or anc_b < cur_b:
                    continue
                if anc_a > cur_a or anc_b > cur_b:
                    _align_range(seq_a, cur_a, anc_a, seq_b, cur_b, anc_b, out, depth + 1)
                # Extend matching run greedily from anchor
                run = 1
                while anc_a + run < a1 and anc_b + run < b1 and seq_a[anc_a + run] == seq_b[anc_b + run]:
                    run += 1
                out.append(AlignOp("equal", anc_a, anc_a + run, anc_b, anc_b + run))
                cur_a = anc_a + run
                cur_b = anc_b + run
            if cur_a < a1 or cur_b < b1:
                _align_range(seq_a, cur_a, a1, seq_b, cur_b, b1, out, depth + 1)
        else:
            # Extremely repetitive large block with zero unique anchors:
            # Find rare shared tokens to split, else emit single replace block
            freq_a = Counter(seq_a[a0:a1])
            freq_b = Counter(seq_b[b0:b1])
            shared = [tok for tok in freq_a if tok in freq_b]
            if shared and depth < 6:
                rarest = min(shared, key=lambda t: freq_a[t] + freq_b[t])
                ia = seq_a.index(rarest, a0, a1)
                ib = seq_b.index(rarest, b0, b1)
                _align_range(seq_a, a0, ia, seq_b, b0, ib, out, depth + 1)
                out.append(AlignOp("equal", ia, ia + 1, ib, ib + 1))
                _align_range(seq_a, ia + 1, a1, seq_b, ib + 1, b1, out, depth + 1)
            else:
                out.append(AlignOp("replace", a0, a1, b0, b1))

    if suf > 0:
        out.append(AlignOp("equal", suf_a0, suf_a0 + suf, suf_b0, suf_b0 + suf))


def align_keys(keys_a: list[str], keys_b: list[str]) -> list[AlignOp]:
    """Align two lists of string keys and merge adjacent operations of the same tag."""
    # Intern strings to integer IDs for fast comparison and lower memory pressure
    intern: dict[str, int] = {}
    seq_a: list[int] = []
    for k in keys_a:
        tid = intern.get(k)
        if tid is None:
            tid = len(intern)
            intern[k] = tid
        seq_a.append(tid)
    seq_b: list[int] = []
    for k in keys_b:
        tid = intern.get(k)
        if tid is None:
            tid = len(intern)
            intern[k] = tid
        seq_b.append(tid)

    raw: list[AlignOp] = []
    _align_range(seq_a, 0, len(seq_a), seq_b, 0, len(seq_b), raw)

    # Merge adjacent ops of identical type (or adjacent non-equal chunks into unified replace bubbles)
    merged: list[AlignOp] = []
    for op in raw:
        if op.a0 == op.a1 and op.b0 == op.b1:
            continue
        if merged and merged[-1].tag == op.tag:
            merged[-1].a1 = op.a1
            merged[-1].b1 = op.b1
        elif merged and merged[-1].tag != "equal" and op.tag != "equal":
            merged[-1].tag = "replace"
            merged[-1].a1 = op.a1
            merged[-1].b1 = op.b1
        else:
            merged.append(op)
    return merged
