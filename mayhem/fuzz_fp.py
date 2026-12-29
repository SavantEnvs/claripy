#!/usr/bin/python3
"""Floating-point ASTs: rounding modes, conversions, IEEE bit casts, concrete and solver evaluation."""

import math
import struct
import sys

import _fz
import atheris

claripy = _fz.claripy


def fpval(fdp):
    sort = fdp.PickValueInList(list(_fz.FP_SORTS))
    return claripy.FPV(fdp.ConsumeFloat() if sort is claripy.FSORT_DOUBLE else fdp.ConsumeRegularFloat(), sort)


def TestOneInput(data):
    fdp = atheris.FuzzedDataProvider(data)
    try:
        rm = fdp.PickValueInList(list(_fz.RMS))
        a, b = fpval(fdp), fpval(fdp)
        if a.sort != b.sort:
            b = claripy.fpToFP(rm, b, a.sort)
        ops = (
            claripy.fpAdd(rm, a, b), claripy.fpSub(rm, a, b), claripy.fpMul(rm, a, b),
            claripy.fpDiv(rm, a, b), claripy.fpSqrt(rm, a), claripy.fpNeg(a), claripy.fpAbs(a),
        )  # fmt: skip
        for r in ops:
            assert r.concrete
        # known answers
        assert claripy.fpToIEEEBV(a).concrete_value == int.from_bytes(
            struct.pack(">d" if a.sort is claripy.FSORT_DOUBLE else ">f", a.args[0]), "big"
        ) or math.isnan(a.args[0])
        claripy.fpToSBV(rm, a, 32)
        claripy.fpToUBV(rm, a, 16)
        claripy.fpIsNaN(a), claripy.fpIsInf(a), claripy.fpLT(a, b), claripy.fpEQ(a, b), claripy.fpGEQ(a, b)
        claripy.fpToFP(rm, claripy.BVV(fdp.ConsumeIntInRange(0, 2**32 - 1), 32), claripy.FSORT_DOUBLE)
        claripy.fpToFPUnsigned(rm, claripy.BVV(fdp.ConsumeIntInRange(0, 2**32 - 1), 32), claripy.FSORT_FLOAT)
        claripy.fpFP(
            claripy.BVV(fdp.ConsumeIntInRange(0, 1), 1),
            claripy.BVV(fdp.ConsumeIntInRange(0, 2**11 - 1), 11),
            claripy.BVV(fdp.ConsumeIntInRange(0, 2**52 - 1), 52),
        )
        # symbolic: solve for an FP variable equal to a + b through z3
        x = claripy.FPS("x", a.sort)
        s = claripy.Solver()
        s.add(claripy.fpEQ(claripy.fpAdd(rm, x, b), claripy.fpAdd(rm, a, b)))
        if s.satisfiable():
            s.eval(claripy.fpToIEEEBV(x), 1)
    except claripy.ClaripyError:
        pass
    return 0


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
