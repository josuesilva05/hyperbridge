#!/usr/bin/env python3
"""Differential runner Dynarmic vs Unicorn (G2/G3).

Roda fixtures ELF64 AArch64 estaticos no oraculo Unicorn
(tools/unicorn-oracle/oracle.py) e no Dynarmic+MinimalKernel
(examples/run_static), comparando exit code e stdout.

Uso (da raiz do repositorio):
    python tools/diff-runner/diff_runner.py
    python tools/diff-runner/diff_runner.py tests/fixtures/hello_aarch64.elf ...

Requisitos: Python 3 + unicorn (2.1.4) + build nativo do Dynarmic
(HB_DYNARMIC_LIBDIR/HB_BOOST_INCLUDE_DIR para o build da bridge).
"""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ORACLE = os.path.join(ROOT, "tools", "unicorn-oracle", "oracle.py")
DEFAULT_FIXTURES = [
    "tests/fixtures/hello_aarch64.elf",
    "tests/fixtures/mem_aarch64.elf",
    "tests/fixtures/diff_probe_aarch64.elf",
]


def run_json(cmd):
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    # run_static pode emitir avisos do cargo antes do JSON; pega a ultima
    # linha que comeca com '{'.
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip().startswith("{")]
    if not lines:
        return None, proc.stderr or proc.stdout
    try:
        return json.loads(lines[-1]), None
    except json.JSONDecodeError as exc:
        return None, f"JSON invalido: {exc}: {lines[-1]!r}"


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    fixtures = args or DEFAULT_FIXTURES
    failures = 0
    for rel in fixtures:
        path = rel if os.path.isabs(rel) else os.path.join(ROOT, rel)
        if not os.path.exists(path):
            print(f"SKIP {rel}: arquivo ausente")
            failures += 1
            continue
        oracle, oerr = run_json([sys.executable, ORACLE, path])
        if oerr:
            print(f"ERRO unicorn {rel}: {oerr}")
            failures += 1
            continue
        dyn, derr = run_json(
            [
                "cargo",
                "run",
                "-q",
                "-p",
                "hyperbridge-runtime",
                "--features",
                "dynarmic",
                "--example",
                "run_static",
                "--",
                path,
            ]
        )
        if derr:
            print(f"ERRO dynarmic {rel}: {derr[:400]}")
            failures += 1
            continue
        ok = (
            oracle.get("exit") == dyn.get("exit")
            and oracle.get("stdout") == dyn.get("stdout")
            and oracle.get("error") is None
            and dyn.get("error") is None
        )
        status = "OK" if ok else "DIFF"
        print(
            f"{status} {rel}: exit unicorn={oracle.get('exit')} dynarmic={dyn.get('exit')} "
            f"stdout unicorn={oracle.get('stdout')!r} dynarmic={dyn.get('stdout')!r}"
        )
        if not ok:
            failures += 1
    print(f"{len(fixtures) - failures}/{len(fixtures)} fixtures iguais")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
