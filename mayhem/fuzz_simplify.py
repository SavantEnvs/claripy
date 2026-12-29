#!/usr/bin/python3
"""AST construction, simplification and replacement, checked against concrete evaluation."""

import sys

import _fz
import atheris

claripy = _fz.claripy


def concretize(expr, assignment):
    return claripy.replace_dict(expr, assignment)


def TestOneInput(data):
    fdp = atheris.FuzzedDataProvider(data)
    b = _fz.Builder(fdp, max_nodes=30)
    try:
        e = b.any_bv() if fdp.ConsumeBool() else b.boolean()
        simp = claripy.simplify(e)
        assert simp.depth <= e.depth or simp.variables <= e.variables
        repr(e), str(simp), hash(e), e.canonicalize()
        # Differential oracle: under any concrete assignment, simplify() must not change the value.
        assignment = {v.hash(): _fz.claripy.BVV(fdp.ConsumeIntInRange(0, (1 << v.size()) - 1), v.size())
                      for v in b.vars.values()}  # fmt: skip
        c1, c2 = concretize(e, assignment), concretize(simp, assignment)
        if c1.concrete and c2.concrete:
            assert c1.concrete_value == c2.concrete_value, (e, simp, assignment)
        # replace one variable by another expression of the same width
        v = fdp.PickValueInList(list(b.vars.values()))
        r = claripy.replace(e, v, b.bv(v.size()))
        r.variables
    except claripy.ClaripyError:
        pass
    return 0


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
