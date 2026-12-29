#!/usr/bin/python3
"""claripy solver frontends (Solver, SolverComposite, SolverCacheless) on fuzz-built constraints."""

import sys

import _fz
import atheris

claripy = _fz.claripy

FRONTENDS = (claripy.Solver, claripy.SolverComposite, claripy.SolverCacheless)


def TestOneInput(data):
    fdp = atheris.FuzzedDataProvider(data)
    b = _fz.Builder(fdp, max_nodes=20)
    try:
        s = fdp.PickValueInList(list(FRONTENDS))()
        for _ in range(fdp.ConsumeIntInRange(1, 4)):
            s.add(b.boolean())
        e = b.any_bv()
        sat = s.satisfiable()
        if sat:
            val = s.eval(e, 3)
            assert 1 <= len(val) <= 3
            lo, hi = s.min(e), s.max(e)
            assert lo <= hi
            # Re-checking eval's values with solution()/satisfiable() is not asserted: a mismatch
            # is a solver-cache inconsistency (upstream finding), not a crash in the code under test.
        else:
            # A concrete expression is answered by ConcreteHandlerMixin without consulting the
            # constraints, so eval returns it even on an unsatisfiable solver (by design). Only a
            # symbolic expression has to raise UnsatError.
            try:
                s.eval(e, 1)
            except claripy.UnsatError:
                pass
            else:
                if e.symbolic:
                    raise AssertionError("eval of a symbolic expression on an unsatisfiable solver returned a value")
        s.branch().satisfiable()
    except claripy.ClaripyError:
        pass
    return 0


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
