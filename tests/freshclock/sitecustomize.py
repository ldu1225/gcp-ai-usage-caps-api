"""Test harness: make time.monotonic() start near 0 for this process, like a freshly started Cloud Run sandbox."""
import time as _time
_orig = _time.monotonic
_boot = _orig() - 0.5
_time.monotonic = lambda: _orig() - _boot
