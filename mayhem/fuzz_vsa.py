#!/usr/bin/python3
"""VSA backend: StridedInterval / ValueSet arithmetic, union, intersection, widening."""

import sys

import _fz
import atheris

claripy = _fz.claripy


def si(fdp, bits):
    """A well-formed StridedInterval: upper = lower + k*stride (mod 2**bits); stride 0 is a singleton."""
    mask = (1 << bits) - 1
    lo = fdp.ConsumeIntInRange(0, mask)
    stride = fdp.ConsumeIntInRange(0, min(mask, 1 << 8))
    if stride == 0:
        return claripy.SI(bits=bits, stride=0, lower_bound=lo, upper_bound=lo)
    k = fdp.ConsumeIntInRange(0, mask // stride)
    return claripy.SI(bits=bits, stride=stride, lower_bound=lo, upper_bound=(lo + k * stride) & mask)


def TestOneInput(data):
    fdp = atheris.FuzzedDataProvider(data)
    try:
        bits = fdp.PickValueInList([1, 8, 16, 32, 64])
        a, b = si(fdp, bits), si(fdp, bits)
        vsa = claripy.backends.vsa
        ops = (
            a + b, a - b, a * b, a & b, a | b, a ^ b, ~a, -a, a << b, a >> b, a // b, a % b,
            a.union(b), a.intersection(b), a.widen(b),
            claripy.ZeroExt(8, a), claripy.SignExt(8, a), claripy.Concat(a, b),
            claripy.Extract(bits - 1, bits // 2, a), claripy.Reverse(a) if bits % 8 == 0 else a,
        )  # fmt: skip
        for o in ops:
            r = vsa.convert(o)
            repr(r)
            if hasattr(r, "cardinality"):
                r.cardinality
        for cmp in (claripy.ULT(a, b), claripy.SLE(a, b), a == b, a != b):
            vsa.convert(cmp)
        s = claripy.SolverVSA()
        s.add(claripy.ULE(a, b))
        s.satisfiable()
        s.eval(a, 5)
        s.min(a), s.max(a)
    except claripy.ClaripyError:
        pass
    return 0


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
