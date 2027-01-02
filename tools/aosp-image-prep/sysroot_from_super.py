#!/usr/bin/env python3
"""Monta o sysroot do G3 a partir do `1.super.img` da imagem AOSP API 30.

Entrada esperada: o `system.img` extraído do ZIP da imagem (pinado em
assets/aosp-image/manifest.toml) é um GPT com `1.super.img` (partições
dinâmicas). Este script:
  1. localiza as partições ext4 do super (magic 0xEF53 em fronteiras de 1 MiB);
  2. fatia a partição `system` para um arquivo temporário `system.ext4`;
  3. extrai o subconjunto do sysroot com 7z (bin/linker64, lib64/*.so,
     lib64/bootstrap/*, build.prop, etc/);
  4. conserta os symlinks que o 7z não cria no Windows (API 30: linker64 e
     libc/libm/libdl/libdl_android em lib64 apontam para bootstrap/) copiando
     o arquivo real;
  5. gera `sysroot-manifest.toml` com tamanho + SHA-256 dos arquivos núcleo.

Uso:
  python tools/aosp-image-prep/sysroot_from_super.py \
      --super "%LOCALAPPDATA%/hyperbridge/aosp-30/gpt/1.super.img" \
      --out   "%LOCALAPPDATA%/hyperbridge/aosp-30/sysroot" \
      --sevenzip "C:/Program Files/7-Zip/7z.exe"

Requisitos: Python 3, 7-Zip >= 24 (abre ext4). Nada é gravado no repositório.
"""
import argparse
import hashlib
import os
import shutil
import struct
import subprocess
import sys

MiB = 1 << 20

# Subconjunto extraído do system.ext4 (caminhos relativos à raiz do sistema).
EXTRACT_PATTERNS = [
    "system/bin/bootstrap/linker64",
    "system/bin/linker64",
    "system/bin/toybox",
    "system/bin/logcat",
    "system/bin/sh",
    "system/lib64/bootstrap/*",
    "system/lib64/*.so",
    "system/build.prop",
    "system/etc/*",
]

# Symlinks do layout API 30 (system/lib64/*.so -> bootstrap/*.so e
# system/bin/linker64 -> bootstrap/linker64).
BOOTSTRAP_COPIES = [
    ("system/bin/bootstrap/linker64", "system/bin/linker64"),
    ("system/lib64/bootstrap/libc.so", "system/lib64/libc.so"),
    ("system/lib64/bootstrap/libm.so", "system/lib64/libm.so"),
    ("system/lib64/bootstrap/libdl.so", "system/lib64/libdl.so"),
    ("system/lib64/bootstrap/libdl_android.so", "system/lib64/libdl_android.so"),
]

# Arquivos núcleo do G3 (entram no manifesto com SHA-256).
CORE_FILES = [
    "system/bin/linker64",
    "system/build.prop",
    "system/lib64/bootstrap/libc.so",
    "system/lib64/bootstrap/libm.so",
    "system/lib64/bootstrap/libdl.so",
    "system/lib64/bootstrap/libdl_android.so",
    "system/lib64/libc.so",
    "system/lib64/libm.so",
    "system/lib64/libdl.so",
    "system/lib64/libdl_android.so",
    "system/lib64/liblog.so",
    "system/lib64/libz.so",
    "system/lib64/libstdc++.so",
    "system/lib64/libc++.so",
    "system/lib64/libandroid.so",
    "system/lib64/libbase.so",
    "system/lib64/libutils.so",
    "system/lib64/libcutils.so",
    "system/lib64/libnativewindow.so",
    "system/lib64/libnativebridge_lazy.so",
    "system/lib64/libnativeloader_lazy.so",
]


def find_ext4_partitions(img_path: str):
    found = []
    with open(img_path, "rb") as f:
        f.seek(0, 2)
        size = f.tell()
        f.seek(4096)
        geo = f.read(4)
        if geo != b"gDla":  # LP_METADATA_GEOMETRY_MAGIC
            print("aviso: assinatura LP geometry ausente (super esperado)", file=sys.stderr)
        o = 0
        while o + 0x438 + 64 < size:
            f.seek(o + 0x438)
            if f.read(2) == b"\x53\xef":  # s_magic = 0xEF53
                f.seek(o + 1024)
                sb = f.read(1024)
                log_block = struct.unpack_from("<I", sb, 24)[0]
                blocks_lo = struct.unpack_from("<I", sb, 4)[0]
                blocks_hi = struct.unpack_from("<I", sb, 0x150)[0]
                blocks = blocks_lo | (blocks_hi << 32)
                label = sb[0x78:0x88].split(b"\0")[0].decode("utf-8", "replace")
                found.append(
                    {
                        "offset": o,
                        "label": label,
                        "size": (1024 << log_block) * blocks,
                    }
                )
            o += MiB
    return found


def slice_file(src: str, dst: str, offset: int, size: int) -> None:
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        fi.seek(offset)
        left = size
        while left > 0:
            buf = fi.read(min(16 * MiB, left))
            if not buf:
                raise SystemExit(f"EOF inesperado com {left} bytes faltando")
            fo.write(buf)
            left -= len(buf)


def sha256_of(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--super", required=True, help="caminho do 1.super.img")
    ap.add_argument("--out", required=True, help="diretório do sysroot (fora do repo)")
    ap.add_argument("--sevenzip", default="7z", help="executável 7z (>= 24)")
    args = ap.parse_args()

    parts = find_ext4_partitions(args.super)
    for p in parts:
        print(f"ext4 @ {p['offset']:#x} label={p['label']!r} size={p['size']} ({p['size'] / MiB:.1f} MiB)")
    system = next((p for p in parts if p["label"] in ("/", "system")), None)
    if system is None:
        raise SystemExit("partição system não encontrada no super")

    out_dir = os.path.abspath(args.out)
    os.makedirs(out_dir, exist_ok=True)
    tmp_ext4 = os.path.join(out_dir, "system.ext4.tmp")
    print("fatiando partição system ->", tmp_ext4)
    slice_file(args.super, tmp_ext4, system["offset"], system["size"])
    try:
        cmd = [args.sevenzip, "x", "-y", f"-o{out_dir}", tmp_ext4, *EXTRACT_PATTERNS]
        proc = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace"
        )
        combined = proc.stdout or ""
        # 7z retorna != 0 quando não consegue criar symlinks no Windows (esperado).
        link_errors = [l for l in combined.splitlines() if "symbolic link" in l.lower()]
        if proc.returncode != 0 and not link_errors:
            print(combined[-2000:], file=sys.stderr)
            raise SystemExit(f"7z falhou (exit {proc.returncode})")
        if link_errors:
            print(f"nota: {len(link_errors)} symlinks do ext4 não criados (Windows) — copiando do bootstrap")
    finally:
        try:
            os.remove(tmp_ext4)
        except OSError:
            pass

    for src_rel, dst_rel in BOOTSTRAP_COPIES:
        src = os.path.join(out_dir, src_rel)
        dst = os.path.join(out_dir, dst_rel)
        if os.path.isfile(src):
            shutil.copyfile(src, dst)

    manifest_path = os.path.join(out_dir, "sysroot-manifest.toml")
    lines = [
        "# Gerado por tools/aosp-image-prep/sysroot_from_super.py — NÃO versionar o sysroot.",
        f"source_super_size = {os.path.getsize(args.super)}",
        f"system_partition_offset = {system['offset']}",
        f"system_partition_size = {system['size']}",
        "",
    ]
    total = 0
    for rel in CORE_FILES:
        path = os.path.join(out_dir, rel)
        if not os.path.isfile(path):
            lines.append(f'# AUSENTE: {rel}')
            continue
        size = os.path.getsize(path)
        total += size
        lines.append(f'[[core]]\npath = "{rel}"\nsize = {size}\nsha256 = "{sha256_of(path)}"\n')
    with open(manifest_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"sysroot em {out_dir}; núcleo com {len(CORE_FILES)} arquivos, {total / MiB:.2f} MiB")
    print("manifesto:", manifest_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
