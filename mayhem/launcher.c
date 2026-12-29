/* launcher.c — a tiny ELF that exec()s a Python harness, forwarding argv.
 *
 * Mayhem needs an ELF as every target `cmd:`. claripy is pure Python, so each Atheris libFuzzer
 * harness is a .py; this shim execs `python3 <PY_SCRIPT> <args...>` and the Python process IS the
 * libFuzzer target. Built with $DEBUG_FLAGS (DWARF <= 3), dynamically linked so the verify-repo
 * sabotage check (LD_PRELOAD constructor) can neuter it.
 */
#include <stdlib.h>
#include <unistd.h>

#ifndef PY_SCRIPT
#error "PY_SCRIPT must be defined"
#endif

int main(int argc, char **argv) {
    char **nv = (char **)malloc((size_t)(argc + 2) * sizeof(char *));
    if (!nv) return 1;
    nv[0] = (char *)"python3";
    nv[1] = (char *)PY_SCRIPT;
    for (int i = 1; i < argc; i++) nv[i + 1] = argv[i];
    nv[argc + 1] = NULL;
    execvp("python3", nv);
    return 127; /* exec failed */
}
