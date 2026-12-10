#!/usr/bin/env python3

import os
import subprocess
from pathlib import Path

BASE = Path.home() / "ret2csu"
HERE = BASE / "src"

TARGET = HERE / "level5"
LIBC_ORIGINAL = HERE / "libc.so.6"

LIBDIR = BASE / "glibc_candidate/lib/x86_64-linux-gnu"
LOADER = LIBDIR / "ld-2.23.so"
LIBC_CANDIDATE = LIBDIR / "libc.so.6"


def run_command(args):
    print("\n$", " ".join(map(str, args)))
    subprocess.run(args, check=False)


def section(title):
    print("\n" + "=" * 65)
    print(title)
    print("=" * 65)


def main():
    section("1. 实验文件")

    for path in [
        TARGET,
        LIBC_ORIGINAL,
        LOADER,
        LIBC_CANDIDATE
    ]:
        print(f"{path}: {'存在' if path.exists() else '不存在'}")

    if not TARGET.exists():
        print("错误：找不到 level5")
        return

    section("2. ELF 文件信息")
    run_command(["file", str(TARGET)])

    section("3. 安全属性")
    run_command(["checksec", f"--file={TARGET}"])

    section("4. 漏洞函数反汇编")
    run_command([
        "objdump", "-d", "-M", "intel",
        str(TARGET)
    ])

    section("5. CSU Gadget 反汇编")
    run_command([
        "objdump", "-d", "-M", "intel",
        "--start-address=0x4005c0",
        "--stop-address=0x400630",
        str(TARGET)
    ])

    section("6. 函数符号")
    run_command([
        "readelf", "-s", str(TARGET)
    ])

    section("7. 原始 GLIBC 版本")
    if LIBC_ORIGINAL.exists():
        run_command([
            "strings", "-a", str(LIBC_ORIGINAL)
        ])

    section("8. 候选 GLIBC 版本")
    if LIBC_CANDIDATE.exists():
        run_command([
            "strings", "-a", str(LIBC_CANDIDATE)
        ])

    section("9. 动态加载器")
    if LOADER.exists():
        run_command(["file", str(LOADER)])

    section("演示结束")
    print("已完成目标程序、Gadget 和运行库的静态分析展示。")
    print("本程序没有发送利用载荷，也没有执行 ROP 链。")


if __name__ == "__main__":
    main()
