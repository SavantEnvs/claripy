"""Shared helpers for the claripy Atheris harnesses (imported by the sibling mayhem/fuzz_*.py files).

claripy is imported from the source tree in /mayhem (not a pip copy) so the fuzzed code is the
checked-out code, which is also what the PATCH tier edits and rebuilds.
"""

import logging
import os
import sys

sys.path.insert(0, os.environ.get("SRC", "/mayhem"))

import atheris  # noqa: E402

with atheris.instrument_imports(include=["claripy"]):
    import claripy  # noqa: E402

logging.disable(logging.CRITICAL)

WIDTHS = (1, 3, 8, 16, 32)
FP_SORTS = (claripy.FSORT_FLOAT, claripy.FSORT_DOUBLE)
RMS = (
    claripy.RM.RM_NearestTiesEven,
    claripy.RM.RM_NearestTiesAwayFromZero,
    claripy.RM.RM_TowardsZero,
    claripy.RM.RM_TowardsPositiveInf,
    claripy.RM.RM_TowardsNegativeInf,
)


class Budget(Exception):
    """Raised internally when the expression budget is spent (not a claripy error)."""


class Builder:
    """Decode fuzz bytes into a typed claripy expression tree over a few symbolic variables."""

    def __init__(self, fdp, max_nodes=24, widths=WIDTHS):
        self.fdp = fdp
        self.left = max_nodes
        self.vars = {}
        self.widths = widths
        for i in range(fdp.ConsumeIntInRange(1, 3)):
            w = fdp.PickValueInList(list(widths))
            self.vars[f"v{i}"] = claripy.BVS(f"v{i}", w)

    def pick(self, seq):
        return self.fdp.PickValueInList(list(seq))

    def const(self, width):
        return claripy.BVV(self.fdp.ConsumeIntInRange(0, (1 << width) - 1), width)

    def leaf(self, width):
        same = [v for v in self.vars.values() if v.size() == width]
        if same and self.fdp.ConsumeBool():
            return self.pick(same)
        if self.fdp.ConsumeIntInRange(0, 3) == 0:
            # Convert some variable to the wanted width.
            v = self.pick(self.vars.values())
            return self.resize(v, width)
        return self.const(width)

    @staticmethod
    def resize(v, width):
        n = v.size()
        if n == width:
            return v
        if n > width:
            return claripy.Extract(width - 1, 0, v)
        return claripy.ZeroExt(width - n, v)

    def bv(self, width, depth=0):
        self.left -= 1
        if self.left <= 0 or depth > 5:
            return self.leaf(width)
        op = self.fdp.ConsumeIntInRange(0, 24)
        d = depth + 1
        if op <= 2:
            return self.leaf(width)
        if op <= 13:
            a, b = self.bv(width, d), self.bv(width, d)
            return self.binop(op, a, b)
        if op == 14:
            return ~self.bv(width, d)
        if op == 15:
            return -self.bv(width, d)
        if op == 16:
            return claripy.If(self.boolean(d), self.bv(width, d), self.bv(width, d))
        if op == 17 and width > 1:
            k = self.fdp.ConsumeIntInRange(1, width - 1)
            return claripy.Concat(self.bv(k, d), self.bv(width - k, d))
        if op == 18:
            extra = self.fdp.ConsumeIntInRange(0, 8)
            lo = self.fdp.ConsumeIntInRange(0, extra)
            return claripy.Extract(lo + width - 1, lo, self.bv(width + extra, d))
        if op == 19 and width > 1:
            k = self.fdp.ConsumeIntInRange(1, width - 1)
            ext = claripy.ZeroExt if self.fdp.ConsumeBool() else claripy.SignExt
            return ext(width - k, self.bv(k, d))
        if op == 20:
            rot = claripy.RotateLeft if self.fdp.ConsumeBool() else claripy.RotateRight
            return rot(self.bv(width, d), self.shamt(self.bv(width, d)))
        if op == 21:
            return claripy.Reverse(self.bv(width, d)) if width % 8 == 0 else self.leaf(width)
        if op == 22:
            return claripy.LShR(self.bv(width, d), self.shamt(self.bv(width, d)))
        if op == 23:
            return claripy.SMod(self.bv(width, d), self.bv(width, d))
        return self.bv(width, d) << self.fdp.ConsumeIntInRange(0, width)

    @staticmethod
    def shamt(b):
        """Bound a shift amount to the operand width.

        The concrete backend computes ``value << amount`` as a Python int, so an amount of 2**32
        allocates 512 MB and the run dies of OOM with no claripy frame. Shifts of at least the
        width are still reached (the mask allows up to 2*width-1), only the huge ones are not.
        """
        n = b.size()
        return b & claripy.BVV(min((1 << n) - 1, 63), n)

    @staticmethod
    def binop(op, a, b):
        return (
            a + b,
            a - b,
            a * b,
            a & b,
            a | b,
            a ^ b,
            a << Builder.shamt(b),
            a >> Builder.shamt(b),
            a // b,
            a % b,
            claripy.SDiv(a, b),
            claripy.SMod(a, b),
        )[op - 3]

    def boolean(self, depth=0):
        self.left -= 1
        if self.left <= 0 or depth > 5:
            w = self.pick(self.widths)
            return self.leaf(w) == self.leaf(w)
        op = self.fdp.ConsumeIntInRange(0, 9)
        d = depth + 1
        if op <= 5:
            w = self.pick(self.widths)
            a, b = self.bv(w, d), self.bv(w, d)
            return (
                claripy.ULT(a, b),
                claripy.UGE(a, b),
                claripy.SLT(a, b),
                claripy.SLE(a, b),
                a == b,
                a != b,
            )[op]
        if op == 6:
            return claripy.And(self.boolean(d), self.boolean(d))
        if op == 7:
            return claripy.Or(self.boolean(d), self.boolean(d))
        if op == 8:
            return claripy.Not(self.boolean(d))
        return claripy.If(self.boolean(d), self.boolean(d), self.boolean(d))

    def any_bv(self, depth=0):
        return self.bv(self.pick(self.widths), depth)
