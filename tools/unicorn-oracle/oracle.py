#!/usr/bin/env python3
"""Oráculo diferencial (G2): executa um ELF64 AArch64 estático no Unicorn
até `exit`/`exit_group`, implementando o mesmo kernel mínimo dos testes
(`write`, `exit`), e imprime stdout + código de saída em JSON.

Uso:
    python tools/unicorn-oracle/oracle.py tests/fixtures/hello_aarch64.elf
    python tools/unicorn-oracle/oracle.py tests/fixtures/mem_aarch64.elf

Requisitos: Python 3 + `pip install unicorn` (testado com unicorn 2.1.4).
Objetivo: comparar o resultado com o Dynarmic (`cargo test --features
dynarmic`), detectando divergências de semântica AArch64.

Limitações: só ELF64 LE estático (PT_LOAD); syscalls mínimas; sem
exceções além de SVC; página de pilha fixa em 0x3FFF0000 (SP=0x3FFF0F00),
a mesma dos testes de runtime.
"""
import json
import struct
import sys

from unicorn import (
    UC_ARCH_ARM64,
    UC_HOOK_INTR,
    UC_MODE_LITTLE_ENDIAN,
    UC_PROT_EXEC,
    UC_PROT_READ,
    UC_PROT_WRITE,
    Uc,
    UcError,
)
from unicorn import arm64_const as a64

PAGE = 0x1000
STACK_BASE = 0x3FFF0000
STACK_TOP = 0x3FFF0F00

NR_WRITE = 64
NR_EXIT = 93
NR_EXIT_GROUP = 94


def parse_elf(data: bytes):
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise SystemExit("não é ELF64 little-endian")
    e_entry = struct.unpack_from("<Q", data, 24)[0]
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", data, off)
        p_offset, p_vaddr, _paddr, p_filesz, p_memsz = struct.unpack_from(
            "<QQQQQ", data, off + 8
        )
        if p_type == 1:  # PT_LOAD
            segs.append((p_vaddr, p_memsz, p_offset, p_filesz, p_flags))
    return e_entry, segs


def xreg(i: int) -> int:
    return getattr(a64, f"UC_ARM64_REG_X{i}")


def run(elf_path: str):
    with open(elf_path, "rb") as f:
        data = f.read()
    entry, segs = parse_elf(data)

    uc = Uc(UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN)
    mapped = set()

    def ensure_mapped(start: int, size: int, perms: int):
        first = start & ~(PAGE - 1)
        last = (start + size + PAGE - 1) & ~(PAGE - 1)
        for page in range(first, last, PAGE):
            if page not in mapped:
                uc.mem_map(page, PAGE, perms)
                mapped.add(page)

    for vaddr, memsz, offset, filesz, flags in segs:
        perms = 0
        if flags & 4:
            perms |= UC_PROT_READ
        if flags & 2:
            perms |= UC_PROT_WRITE
        if flags & 1:
            perms |= UC_PROT_EXEC
        ensure_mapped(vaddr, memsz, perms)
        if filesz:
            uc.mem_write(vaddr, data[offset : offset + filesz])

    # Pilha (mesma dos testes de runtime: 0x3FFF0000, SP=0x3FFF0F00).
    if STACK_BASE not in mapped:
        uc.mem_map(STACK_BASE, PAGE, UC_PROT_READ | UC_PROT_WRITE)
        mapped.add(STACK_BASE)

    uc.reg_write(a64.UC_ARM64_REG_SP, STACK_TOP)
    uc.reg_write(a64.UC_ARM64_REG_PC, entry)

    stdout = bytearray()
    result = {"exit": None, "stdout": "", "svc_count": 0, "error": None}
    stopped = {"done": False}

    def read_mem(addr: int, n: int) -> bytes:
        return bytes(uc.mem_read(addr, n))

    def is_svc(insn: int) -> bool:
        # SVC #imm: 1101 0100 000 imm16 00001
        return insn & 0xFFE0001F == 0xD4000001

    def on_intr(uc_, intno, _user):
        pc = uc_.reg_read(a64.UC_ARM64_REG_PC)
        # Unicorn 2.x (AArch64) já entrega o PC na instrução seguinte ao SVC;
        # versões antigas entregam no próprio SVC. Aceitamos os dois casos.
        prev = struct.unpack("<I", uc_.mem_read(pc - 4, 4))[0]
        cur = struct.unpack("<I", uc_.mem_read(pc, 4))[0]
        if is_svc(prev):
            svc_pc = pc - 4
        elif is_svc(cur):
            svc_pc = pc
            uc_.reg_write(a64.UC_ARM64_REG_PC, pc + 4)
        else:
            result["error"] = (
                f"interrupção inesperada intno={intno} pc={pc:#x} prev={prev:#x} cur={cur:#x}"
            )
            uc_.emu_stop()
            return
        result["svc_count"] += 1
        nr = uc_.reg_read(xreg(8))
        a = [uc_.reg_read(xreg(i)) for i in range(6)]
        del svc_pc
        if nr == NR_WRITE:
            fd, buf, count = a[0], a[1], a[2]
            if fd == 1:
                stdout.extend(read_mem(buf, count))
                uc_.reg_write(xreg(0), count)
            else:
                uc_.reg_write(xreg(0), (-9) & 0xFFFFFFFFFFFFFFFF)  # -EBADF
        elif nr in (NR_EXIT, NR_EXIT_GROUP):
            result["exit"] = a[0] & 0xFFFFFFFF
            if result["exit"] >= 0x80000000:
                result["exit"] -= 0x100000000
            stopped["done"] = True
            uc_.emu_stop()
        else:
            # kernel mínimo desconhecido -> -ENOSYS
            uc_.reg_write(xreg(0), (-38) & 0xFFFFFFFFFFFFFFFF)

    uc.hook_add(UC_HOOK_INTR, on_intr)
    try:
        uc.emu_start(entry, 0, count=1_000_000)
    except UcError as exc:  # noqa: BLE001
        result["error"] = f"unicorn: {exc}"
    result["stdout"] = stdout.decode("utf-8", errors="replace")
    return result


def main() -> int:
    if len(sys.argv) != 2:
        print("uso: oracle.py <elf>", file=sys.stderr)
        return 2
    res = run(sys.argv[1])
    print(json.dumps(res, ensure_ascii=False))
    return 0 if res["exit"] is not None and res["error"] is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
