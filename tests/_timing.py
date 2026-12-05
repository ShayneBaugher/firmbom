"""Wall-clock budgets for tests that assert an operation finishes quickly (hostile inputs, large scans).

The budgets are tuned on a developer machine. Shared CI runners and loaded machines are slower, so
FIRMBOM_TIME_SCALE (default 1.0) multiplies every budget. It is never below 1: a budget can be relaxed
for a slow machine, never tightened past what the test states."""
import os


def _scale() -> float:
    try:
        return max(1.0, float(os.environ.get("FIRMBOM_TIME_SCALE", "1")))
    except ValueError:
        return 1.0


def budget(seconds: float) -> float:
    """``seconds`` scaled for this machine (see FIRMBOM_TIME_SCALE)."""
    return seconds * _scale()
