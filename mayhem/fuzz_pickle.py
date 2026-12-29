#!/usr/bin/python3
"""Pickle round trip of claripy ASTs and solvers, and unpickling of corrupted claripy pickles.

Raw pickle.loads of attacker bytes is arbitrary code execution by design, so corrupted pickles are
loaded through an Unpickler that only resolves names from claripy and a few safe stdlib modules.
"""

import io
import pickle
import pickletools
import sys

import _fz
import atheris

claripy = _fz.claripy

SAFE_MODULES = ("claripy", "collections", "builtins", "functools", "weakref", "_weakrefset", "copyreg")
SAFE_BUILTINS = {"set", "frozenset", "dict", "list", "tuple", "int", "str", "bytes", "bool", "float", "object", "range"}


class SafeUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        top = module.split(".")[0]
        if top not in SAFE_MODULES or (top == "builtins" and name not in SAFE_BUILTINS):
            raise pickle.UnpicklingError(f"{module}.{name} is not allowed")
        return super().find_class(module, name)


BIG = 1 << 16


def big_ints(blob):
    """The integer arguments >= BIG that a pickle's opcodes carry (parsed, never executed)."""
    out = []
    for _op, arg, _pos in pickletools.genops(blob):
        if isinstance(arg, int) and not isinstance(arg, bool) and abs(arg) >= BIG:
            out.append(arg)
    return out


def TestOneInput(data):
    fdp = atheris.FuzzedDataProvider(data)
    b = _fz.Builder(fdp, max_nodes=20)
    try:
        e = b.any_bv() if fdp.ConsumeBool() else b.boolean()
        blob = pickle.dumps(e, protocol=fdp.ConsumeIntInRange(2, pickle.HIGHEST_PROTOCOL))
        back = pickle.loads(blob)
        assert back.identical(e), (e, back)
        s = claripy.Solver()
        s.add(b.boolean())
        s2 = pickle.loads(pickle.dumps(s))
        assert s2.satisfiable() == s.satisfiable()
        # corrupt the pickle: overwrite a few bytes and unpickle with the allow-listed Unpickler
        buf = bytearray(blob)
        for _ in range(fdp.ConsumeIntInRange(1, 4)):
            buf[fdp.ConsumeIntInRange(0, len(buf) - 1)] = fdp.ConsumeIntInRange(0, 255)
        # A byte overwrite can turn a width/length field into a huge int, and building a BV that wide
        # allocates gigabytes. That is the harness's corruption, not a claripy defect, so only streams
        # whose big integers all occur in the original pickle (e.g. a 64-bit BVV value) are loaded.
        try:
            allowed = big_ints(blob)
            for arg in big_ints(bytes(buf)):
                if arg in allowed:
                    allowed.remove(arg)
                else:
                    return 0
        except Exception:  # noqa: BLE001 - genops only parses; a stream it can't parse is corrupt
            return 0
        try:
            obj = SafeUnpickler(io.BytesIO(bytes(buf))).load()
        except (pickle.UnpicklingError, EOFError, ValueError, TypeError, KeyError, IndexError, AttributeError,
                ImportError, OverflowError, UnicodeDecodeError, RecursionError, MemoryError):  # fmt: skip
            return 0  # a corrupt stream is rejected by the pickle machinery; not a claripy defect
        if isinstance(obj, claripy.ast.Base):
            repr(obj)
    except claripy.ClaripyError:
        pass
    return 0


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
