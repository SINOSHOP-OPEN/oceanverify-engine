# -*- coding: utf-8 -*-
"""OVC-11 round 28 (R28-03): atomic replacement for generated public files.

Round 27 saw a test race: a rebuild rewrote a shared published record while
the test suite was reading it, so a reader observed the old digest. Generation
must not expose a half-written file. This helper writes to a temporary file in
the same directory and then renames it over the target with os.replace, which
is atomic on the same filesystem. A concurrent reader therefore sees either
the complete old bytes or the complete new bytes, never a partial file.

Round 29 (R29-03) boundary: atomic replacement solves the torn-write problem,
not the multi-writer logical race. If two generators both read old inputs and
each writes a complete file, the later os.replace can overwrite the newer
version with a stale one. Atomic replace guarantees a reader sees whole bytes;
it does not serialize writers or order their decisions. This module is NOT a
lock service and does not provide a concurrency transaction.

The minimal rule used by this project, enforced by the rebuild driver and
documented in verify/ATOMIC_GENERATION.md, is:

  * one writer for a release chain; no concurrent rebuild of the same chain;
  * verify input digests before writing;
  * recompute output digests after writing;
  * freeze inputs and finish the chain before the full test suite starts.

The temp file is created in the target's own directory, flushed and fsynced
before os.replace, so it is on the same filesystem. Directory-level sync is
platform-dependent and is not claimed here. A reader can still see a complete
but newer object; the process rule above, not this helper, prevents that.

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
