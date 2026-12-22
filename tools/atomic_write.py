# -*- coding: utf-8 -*-
"""OVC-11 round 28 (R28-03): atomic replacement for generated public files.

Round 27 saw a test race: a rebuild rewrote a shared published record while
the test suite was reading it, so a reader observed the old digest. Generation
must not expose a half-written file. This helper writes to a temporary file in
the same directory and then renames it over the target with os.replace, which
is atomic on the same filesystem. A concurrent reader therefore sees either
the complete old bytes or the complete new bytes, never a partial file.

This does not make concurrent rebuild and testing safe by itself: a reader can
still see a complete but newer object. The release rebuild therefore runs to
completion before the full test suite starts, and the inputs a test copies to
its own temporary directory stay read-only for that test. This module only
removes the torn-write failure mode; the process-ordering rule is enforced by
the rebuild driver and documented in the round report.

Standard library only. No network, no credentials.
"""
from __future__ import annotations

import os
import tempfile
from pathlib import Path


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Write data to path by atomic replacement in the parent directory."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".atomic-", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp), str(path))
    except BaseException:
        try:
            tmp.unlink()
        except OSError:  # noqa: BLE001 - best effort cleanup
            pass
        raise
