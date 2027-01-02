#!/usr/bin/env python3
"""Runner de referencia AOSP API 30 num kernel Linux real (kernel-ranchu).

Boota o kernel da imagem AOSP API 30 no qemu-system-aarch64 com um initramfs
minimo contendo o sysroot AOSP (linker64 + libs reais) + o probe ALVO e um
init estatico (tests/fixtures/qemu_ref_init_aarch64.elf) que executa o probe,
captura stdout/stderr e imprime em hex com marcadores. Serve de oraculo de
execucao de referencia para o diferencial formal do G3.

Uso:
    python tools/aosp-ref-runner/ref_runner.py --probe tests/fixtures/ndk_probe_aarch64.elf
    python tools/aosp-ref-runner/ref_runner.py --probe ... --json

Requisitos (fora do repo): sysroot AOSP API 30 (HB_AOSP_SYSROOT), kernel-ranchu
da mesma imagem (HB_AOSP_KERNEL ou %LOCALAPPDATA%/hyperbridge/aosp-30/zip/
arm64-v8a/kernel-ranchu) e qemu-system-aarch64 (HB_QEMU_AARCH64).
"""
import argparse
import json
import os
import re
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
INIT_ELF = os.path.join(ROOT, "tests", "fixtures", "qemu_ref_init_aarch64.elf")

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
DT_NEEDED = 1
DT_STRTAB = 5


def read_elf_info(path):
    data = open(path, "rb").read()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError(f"{path}: nao e ELF64 little-endian")
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    loads = []
    dyn = None
    interp = None
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, _flags = struct.unpack_from("<II", data, off)
        p_offset, p_vaddr, _paddr, p_filesz, _memsz = struct.unpack_from(
            "<QQQQQ", data, off + 8
        )
        if p_type == PT_LOAD:
            loads.append((p_vaddr, p_offset, p_filesz))
        elif p_type == PT_DYNAMIC:
            dyn = (p_offset, p_filesz)
        elif p_type == PT_INTERP:
            raw = data[p_offset : p_offset + p_filesz].split(b"\0")[0]
            interp = raw.decode("utf-8", "replace")
    needed = []
    if dyn is not None:
        entries = []
        o, sz = dyn
        for e in range(o, o + sz, 16):
            tag, val = struct.unpack_from("<qQ", data, e)
            if tag == 0:
                break
            entries.append((tag, val))
        strtab = next((val for tag, val in entries if tag == DT_STRTAB), None)
        str_off = None
        if strtab is not None:
            for vaddr, foff, filesz in loads:
                if vaddr <= strtab < vaddr + filesz:
                    str_off = foff + (strtab - vaddr)
                    break
        if str_off is not None:
            for tag, val in entries:
                if tag == DT_NEEDED:
                    start = str_off + val
                    end = data.index(b"\0", start)
                    needed.append(data[start:end].decode("utf-8", "replace"))
    return interp, needed


def collect_sysroot_files(sysroot, probe):
    files = {}  # guest path (sem / inicial) -> host file
    interp, needed = read_elf_info(probe)
    if interp:
        p = interp.lstrip("/")
        if p.startswith("system/"):
            files[p] = os.path.join(sysroot, p)
    files["system/bin/linker64"] = os.path.join(sysroot, "system/bin/linker64")
    queue = list(needed)
    # Bibliotecas abertas via dlopen pelos probes de referencia (sem NEEDED).
    for extra_lib in ["libz.so"]:
        if os.path.isfile(
            os.path.join(sysroot, "system/lib64", extra_lib)
        ) or os.path.isfile(
            os.path.join(sysroot, "system/lib64/bootstrap", extra_lib)
        ):
            queue.append(extra_lib)
    seen = set()
    while queue:
        name = queue.pop(0)
        if name in seen:
            continue
        seen.add(name)
        lib = os.path.join(sysroot, "system/lib64", name)
        if not os.path.isfile(lib):
            lib = os.path.join(sysroot, "system/lib64/bootstrap", name)
        if not os.path.isfile(lib):
            raise FileNotFoundError(f"biblioteca NEEDED ausente no sysroot: {name}")
        gpath = f"system/lib64/{name}"
        files[gpath] = lib
        _, deps = read_elf_info(lib)
        for dep in deps:
            if dep not in seen:
                queue.append(dep)
    for extra in ["system/build.prop"]:
        p = os.path.join(sysroot, extra)
        if os.path.isfile(p):
            files[extra] = p
    return files


def cpio_newc(entries):
    """entries: list of (name, mode, data, rdevmajor, rdevminor)."""
    buf = bytearray()
    ino = 1

    def pad4():
        while len(buf) % 4:
            buf.append(0)

    for name, mode, data, rdev_major, rdev_minor in entries:
        name_b = name.encode() + b"\0"
        fields = [
            ino,
            mode,
            0,
            0,
            1 if mode & 0o170000 != 0o040000 else 2,
            0,
            len(data),
            0,
            0,
            rdev_major,
            rdev_minor,
            len(name_b),
            0,
        ]
        buf += ("070701" + "".join(f"{x:08x}" for x in fields)).encode()
        buf += name_b
        pad4()
        buf += data
        pad4()
        ino += 1
    name_b = b"TRAILER!!!\0"
    fields = [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(name_b), 0]
    buf += ("070701" + "".join(f"{x:08x}" for x in fields)).encode()
    buf += name_b
    pad4()
    return bytes(buf)


def build_initramfs(path, sysroot, probe, init_elf):
    entries = []
    for d in [
        "dev",
        "proc",
        "tmp",
        "data",
        "system",
        "system/bin",
        "system/lib64",
    ]:
        entries.append((d, 0o040755, b"", 0, 0))
    for dev, minor in [("dev/null", 3), ("dev/zero", 5), ("dev/random", 8), ("dev/urandom", 9)]:
        entries.append((dev, 0o020666, b"", 1, minor))
    entries.append(("tmp", 0o041777, b"", 0, 0))
    # init e probe
    entries.append(("init", 0o100755, open(init_elf, "rb").read(), 0, 0))
    entries.append(("probe", 0o100755, open(probe, "rb").read(), 0, 0))
    for gpath, host in sorted(collect_sysroot_files(sysroot, probe).items()):
        mode = 0o100755 if gpath.endswith(".so") or "/bin/" in gpath else 0o100644
        entries.append((gpath, mode, open(host, "rb").read(), 0, 0))
    data = cpio_newc(entries)
    with open(path, "wb") as f:
        f.write(data)


def default_kernel():
    base = os.environ.get("LOCALAPPDATA", os.path.expanduser("~"))
    return os.path.join(
        base, "hyperbridge", "aosp-30", "zip", "arm64-v8a", "kernel-ranchu"
    )


def run_reference(sysroot, probe, kernel, qemu, timeout):
    with tempfile.TemporaryDirectory(prefix="hb-aref-") as td:
        initramfs = os.path.join(td, "initramfs.cpio")
        build_initramfs(initramfs, sysroot, probe, INIT_ELF)
        cmd = [
            qemu,
            "-M",
            "virt",
            "-cpu",
            "cortex-a57",
            "-m",
            "512M",
            "-nographic",
            "-no-reboot",
            "-kernel",
            kernel,
            "-initrd",
            initramfs,
            "-append",
            "console=ttyAMA0 rdinit=/init panic=-1",
        ]
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
        )
        try:
            out, _ = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout or b""
            proc.kill()
            try:
                out += proc.communicate(timeout=5)[0] or b""
            except Exception:
                pass
    text = out.decode("utf-8", "replace")
    # O console serial pode intercalar linhas do printk do kernel no meio de um
    # dump_file (ex.: aviso "used greatest stack depth" entre "HB_REF_OUT " e
    # o hex), fazendo o regex casar vazio. Remove linhas com timestamp antes
    # de extrair os marcadores.
    text = re.sub(r"\[\s*\d+\.\d+\][^\n]*\n?", "", text)
    match_out = re.search(r"HB_REF_OUT ([0-9a-f]*)", text)
    match_err = re.search(r"HB_REF_ERR ([0-9a-f]*)", text)
    match_exit = re.search(r"HB_REF_EXIT (\d+)", text)
    if not match_exit or not match_out:
        raise RuntimeError(
            "resposta do runner de referencia incompleta; saida do qemu:\n"
            + text[-3000:]
        )
    stdout = bytes.fromhex(match_out.group(1)) if match_out.group(1) else b""
    stderr = bytes.fromhex(match_err.group(1)) if match_err and match_err.group(1) else b""
    return {
        "exit": int(match_exit.group(1)),
        "stdout": stdout.decode("utf-8", "replace"),
        "stderr": stderr.decode("utf-8", "replace"),
        "stdout_hex": stdout.hex(),
        "stderr_hex": stderr.hex(),
        "error": None,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--probe", required=True, help="ELF AArch64 dinâmico alvo")
    ap.add_argument("--sysroot", default=os.environ.get("HB_AOSP_SYSROOT", ""))
    ap.add_argument("--kernel", default=os.environ.get("HB_AOSP_KERNEL", default_kernel()))
    ap.add_argument("--qemu", default=os.environ.get(
        "HB_QEMU_AARCH64", r"C:\Program Files\qemu\qemu-system-aarch64.exe"
    ))
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--plain", action="store_true",
                    help="imprime linhas chave=valor (exit/stdout_hex/stderr_hex)")
    args = ap.parse_args()
    if not args.sysroot:
        ap.error("defina --sysroot ou HB_AOSP_SYSROOT")
    res = run_reference(
        os.path.abspath(args.sysroot),
        os.path.abspath(args.probe),
        args.kernel,
        args.qemu,
        args.timeout,
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False))
    elif args.plain:
        print(f"exit={res['exit']}")
        print(f"stdout_hex={res['stdout_hex']}")
        print(f"stderr_hex={res['stderr_hex']}")
    else:
        print(
            f"exit={res['exit']} stdout={res['stdout']!r} stderr={res['stderr']!r}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
