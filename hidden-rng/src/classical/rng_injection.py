"""RNG injection harness for classical-keygen modules (PRD §13.5 step 2).

Two pieces:

- ``CorpusEntropy``: streams bytes from a pre-generated corpus file
  (``hidden-rng/corpus/{source_id}.bin``) at a tracked offset. Used so that
  every keygen consumes deterministic bits from the audited corpus, not from
  the live entropy source.

- ``injected_urandom``: context manager that monkeypatches ``os.urandom`` to
  pull from a ``CorpusEntropy`` for the duration of the with-block. Per PRD
  §13.5 step 2 — restores the original ``os.urandom`` on exit even if the body
  raises.

Caveat (the reason we have to verify before trusting): Python-level
monkeypatching only intercepts callers that go through ``os.urandom``. If a
library (e.g. ``cryptography`` → OpenSSL) draws entropy via a C-level RNG
that bypasses Python, this harness will SILENTLY fail to inject. ``RSAKeygen.
verify_injection_via_stuck()`` is the empirical gate.
"""
from __future__ import annotations

import json
import os
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional


class CorpusEntropy:
    """Stream bytes from ``corpus/{source_id}.bin`` at a tracked offset.

    The offset is held in memory for the lifetime of this instance and
    optionally persisted to ``corpus/{source_id}.offset.json`` on
    ``commit()`` so subsequent runs don't re-consume the same bits.
    """

    def __init__(
        self,
        source_id: str,
        corpus_dir: Path,
        start_offset: Optional[int] = None,
    ):
        self.source_id = source_id
        self.corpus_dir = Path(corpus_dir)
        self.bin_path = self.corpus_dir / f"{source_id}.bin"
        self.offset_path = self.corpus_dir / f"{source_id}.offset.json"
        if not self.bin_path.exists():
            raise FileNotFoundError(
                f"Corpus file missing: {self.bin_path}. "
                f"Run `python -m src.entropy.generate_corpus --source {source_id}` first."
            )
        self._fh = self.bin_path.open("rb")
        self._size = self.bin_path.stat().st_size
        if start_offset is None:
            start_offset = self._load_offset()
        self._fh.seek(start_offset)
        self._initial_offset = start_offset
        self.bytes_consumed = 0

    def _load_offset(self) -> int:
        if not self.offset_path.exists():
            return 0
        try:
            return int(json.loads(self.offset_path.read_text())["offset"])
        except (KeyError, ValueError, OSError):
            return 0

    def get_bytes(self, n: int) -> bytes:
        if n <= 0:
            return b""
        data = self._fh.read(n)
        if len(data) < n:
            cur = self._initial_offset + self.bytes_consumed + len(data)
            raise RuntimeError(
                f"{self.source_id} corpus underflow: needed {n} bytes at "
                f"offset {cur}, file size is {self._size} bytes. Regenerate "
                f"with a larger --size_mb."
            )
        self.bytes_consumed += n
        return data

    @property
    def current_offset(self) -> int:
        return self._initial_offset + self.bytes_consumed

    def commit(self) -> int:
        """Persist the current offset so future runs resume where we left off."""
        new = self.current_offset
        self.offset_path.write_text(
            json.dumps({"source_id": self.source_id, "offset": new}) + "\n"
        )
        return new

    def close(self) -> None:
        try:
            self._fh.close()
        except Exception:
            pass

    def __enter__(self) -> "CorpusEntropy":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()


@contextmanager
def injected_urandom(entropy: CorpusEntropy) -> Iterator[CorpusEntropy]:
    """Monkeypatch ``os.urandom`` to draw from ``entropy`` for the with-block.

    Restores the original ``os.urandom`` on exit, including on exceptions.

    WARNING: Only intercepts callers that go through ``os.urandom`` at the
    Python level. C-level RNGs (e.g. OpenSSL's internal RAND, called by
    ``cryptography``'s rust backend for RSA keygen) bypass this hook. Always
    verify injection with a deterministic source before trusting results.
    """
    original = os.urandom

    def replacement(n: int) -> bytes:
        return entropy.get_bytes(n)

    os.urandom = replacement  # type: ignore[assignment]
    try:
        yield entropy
    finally:
        os.urandom = original  # type: ignore[assignment]
