"""Abstract entropy source interface shared by every RNG used in the project."""

from __future__ import annotations

from abc import ABC, abstractmethod


class EntropySource(ABC):
    """Byte-oriented RNG abstraction.

    Implementations must return exactly ``n`` bytes per ``read`` call or raise.
    Sources backed by finite data (caches, files) should raise
    ``EntropyExhausted`` when depleted so callers can decide how to recover.
    """

    name: str = "base"

    @abstractmethod
    def read(self, n: int) -> bytes: ...

    def reset(self) -> None:
        """Rewind a replayable source. Default is a no-op."""

    def __repr__(self) -> str:
        return f"<EntropySource {self.name}>"


class EntropyExhausted(RuntimeError):
    """Raised when a finite-capacity entropy source runs out of bytes."""
