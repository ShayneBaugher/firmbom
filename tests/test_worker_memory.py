"""An isolated handler process caps its own memory: a hostile length fails with MemoryError there."""

import subprocess
import sys
import textwrap


def test_worker_memory_cap_turns_a_huge_allocation_into_memory_error():
    code = textwrap.dedent("""
        from firmbom.extract.worker import cap_memory
        assert cap_memory(256 << 20)
        try:
            b = bytearray(1 << 30)
        except MemoryError:
            print("capped")
        else:
            print("allocated", len(b))
    """)
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120)
    assert out.stdout.strip() == "capped", (out.stdout, out.stderr)


def test_no_cap_when_disabled():
    from firmbom.extract.worker import cap_memory
    assert cap_memory(0) is False
