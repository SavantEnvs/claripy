#!/usr/bin/python3
"""z3 backend: AST -> z3 conversion, z3 simplification back to claripy, and model evaluation."""

import sys

import _fz
import atheris

claripy = _fz.claripy


def TestOneInput(data):
    fdp = atheris.FuzzedDataProvider(data)
    b = _fz.Builder(fdp, max_nodes=30)
    try:
        e = b.any_bv() if fdp.ConsumeBool() else b.boolean()
        z = claripy.backends.z3
        zexpr = z.convert(e)
        assert zexpr is not None
        back = z.simplify(e)
        # the z3 simplifier must agree with the claripy one on a concrete assignment
        assignment = {v.hash(): claripy.BVV(fdp.ConsumeIntInRange(0, (1 << v.size()) - 1), v.size())
                      for v in b.vars.values()}  # fmt: skip
        c1 = claripy.replace_dict(e, assignment)
        c2 = claripy.replace_dict(back, assignment)
        if c1.concrete and c2.concrete:
            assert c1.concrete_value == c2.concrete_value, (e, back, assignment)
        z.is_true(e), z.is_false(e)
        if isinstance(e, claripy.ast.Bool):
            sv = z.solver()
            z.add(sv, [e])
            if z.satisfiable(solver=sv):
                z.eval(claripy.BVV(1, 1), 1, solver=sv)
        else:
            sv = z.solver()
            if z.satisfiable(solver=sv):
                z.eval(e, 2, solver=sv)
                z.min(e, solver=sv), z.max(e, solver=sv)
    except claripy.ClaripyError:
        pass
    return 0


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
