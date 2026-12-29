#!/usr/bin/python3
"""Concrete BVV arithmetic (ported from the legacy fuzz_bvv harness) plus a small Solver query."""

import sys

import _fz
import atheris

claripy = _fz.claripy


def solver_part(fdp):
    s = claripy.Solver()
    bw = fdp.ConsumeIntInRange(1, 64)
    var = claripy.BVS("var", bw)
    top = 2**bw - 1
    s.add(var <= fdp.ConsumeIntInRange(0, top))
    s.add(var >= fdp.ConsumeIntInRange(0, top))
    s.add(var != fdp.ConsumeIntInRange(0, top))
    s.add(var % 2 == fdp.ConsumeIntInRange(0, 1))
    s.eval(var, 20)


def TestOneInput(data):
    fdp = atheris.FuzzedDataProvider(data)
    try:
        n = fdp.ConsumeIntInRange(1, 100)
        bv_1 = claripy.BVV(fdp.ConsumeBytes(n))
        bv_2 = claripy.BVV(fdp.ConsumeBytes(n))
        if bv_1.size() != bv_2.size() or bv_1.size() == 0:
            return -1
        a, b = bv_1, bv_2
        # Shift/rotate amounts are bounded (as in _fz.Builder.shamt): the concrete backend computes
        # `value << amount` as a Python int, so a fuzz-chosen 800-bit amount is an OOM, not a bug report.
        sh = _fz.Builder.shamt(b)
        results = [
            a + b, a - b, a * b, a / b, a % b, a << sh, a >> sh, a & b, a | b, a ^ b, ~a, -a,
            a.concat(b), claripy.SDiv(a, b), claripy.SMod(a, b), claripy.LShR(a, sh),
            claripy.RotateLeft(a, sh), claripy.RotateRight(a, sh), claripy.Reverse(a),
            claripy.ZeroExt(8, a), claripy.SignExt(8, a),
        ]  # fmt: skip
        for r in results:
            assert r.concrete
        # Known identities that must hold for concrete values.
        assert (a ^ a).concrete_value == 0
        assert (a - a).concrete_value == 0
        assert (a & b).concrete_value == (a.concrete_value & b.concrete_value)
        assert (a + b).concrete_value == (a.concrete_value + b.concrete_value) % (1 << a.size())
        assert claripy.Reverse(claripy.Reverse(a)).concrete_value == a.concrete_value
        solver_part(fdp)
    except claripy.ClaripyError:
        pass  # Handled, documented library errors (division by zero, unsat, ...)
    return 0


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
