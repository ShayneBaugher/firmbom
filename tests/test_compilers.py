"""Toolchains named in ELF .comment sections."""

from __future__ import annotations

from firmbom.compose.compose import compiler_ident


def test_compiler_ident():
    assert compiler_ident("GCC: (GNU) 12.2.0") == "GCC 12.2.0"
    assert compiler_ident("GCC: (Buildroot 2023.02.1) 12.2.0") == "GCC 12.2.0 (Buildroot 2023.02.1)"
    assert compiler_ident("GCC: (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0") == "GCC 11.4.0 (Ubuntu 11.4.0-1ubuntu1~22.04)"
    assert compiler_ident("Android (8490178, based on r450784d) clang version 14.0.6 "
                          "(https://android.googlesource.com/toolchain/llvm-project)") == "Android clang 14.0.6"
    assert compiler_ident("clang version 17.0.6") == "clang 17.0.6"
    assert compiler_ident("Linker: LLD 14.0.6") == "LLD 14.0.6"
    assert compiler_ident("rustc version 1.70.0 (90c541806 2023-05-31)") == "rustc 1.70.0"
    assert compiler_ident("ARM C/C++ Compiler, 5.06 [Build 750]") == "armcc 5.06 (build 750)"
    assert compiler_ident("ARM/Thumb C/C++ Compiler, RVCT4.0 [Build 821]") == "armcc RVCT 4.0 (build 821)"
    assert compiler_ident("ARM Linker, 5.06 [Build 750]") == "armlink 5.06 (build 750)"
    assert compiler_ident("GCC: (GNU) ") is None
    assert compiler_ident("ArmCC --c90 -c --cpu=Cortex-M4 -o build/x.o") is None
