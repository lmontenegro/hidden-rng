"""SeQRNG REST client and cache-backed entropy source.

The client supports two usage modes:

1. Online: POST to the SeQRNG endpoint and return bytes directly.
2. Cached: prefetch a large blob to disk once, then replay it sequentially
   during experiments for reproducibility and offline work.

The token is ALWAYS read from ``SEQRNG_TOKEN`` — it is never accepted via
function arguments or config files to avoid accidental commits. A local
``.env`` file at the project root is loaded automatically.
"""

from __future__ import annotations

import argparse
import base64
import json
import logging
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, List, Optional, Tuple

import requests
import yaml
from dotenv import load_dotenv

from src.entropy.base import EntropyExhausted, EntropySource

log = logging.getLogger(__name__)

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_CONFIG = _PROJECT_ROOT / "config" / "seqrng.yaml"
_TOKEN_ENV = "SEQRNG_TOKEN"

load_dotenv(_PROJECT_ROOT / ".env")


@dataclass
class SeQRNGConfig:
    endpoint: str
    verify_ssl: bool
    timeout: int
    output_type: str
    package_size: int
    package_total: int
    self_testing_report: int
    total_bytes: int
    cache_dir: Path
    cache_file: str

    @classmethod
    def load(cls, path: Path = _DEFAULT_CONFIG) -> "SeQRNGConfig":
        with path.open("r") as fh:
            raw = yaml.safe_load(fh)
        pf = raw["prefetch"]
        cache_dir = Path(pf["cache_dir"])
        if not cache_dir.is_absolute():
            cache_dir = _PROJECT_ROOT / cache_dir
        return cls(
            endpoint=raw["endpoint"].rstrip("/"),
            verify_ssl=bool(raw.get("verify_ssl", True)),
            timeout=int(raw.get("timeout", 30)),
            output_type=pf.get("output_type", "base64"),
            package_size=int(pf["package_size"]),
            package_total=int(pf["package_total"]),
            self_testing_report=int(pf.get("self_testing_report", 0)),
            total_bytes=int(pf.get("total_bytes", pf["package_size"] * pf["package_total"])),
            cache_dir=cache_dir,
            cache_file=pf.get("cache_file", "qrng_entropy.bin"),
        )

    @property
    def cache_path(self) -> Path:
        return self.cache_dir / self.cache_file

    @property
    def bytes_per_request(self) -> int:
        return self.package_size * self.package_total


def _require_token() -> str:
    token = os.environ.get(_TOKEN_ENV)
    if not token:
        raise RuntimeError(
            f"Environment variable {_TOKEN_ENV} is not set. "
            "Add it to your .env file before hitting the SeQRNG endpoint."
        )
    return token


def _decode_output(payload_data, output_type: str) -> bytes:
    """Accept either a single string or a list of strings."""
    if isinstance(payload_data, list):
        items: Iterable[str] = payload_data
    else:
        items = [payload_data]

    chunks: List[bytes] = []
    for item in items:
        if output_type == "base64":
            chunks.append(base64.b64decode(item))
        elif output_type in ("hex", "hexadecimal"):
            chunks.append(bytes.fromhex(item))
        else:
            raise ValueError(f"Unsupported output_type: {output_type}")
    return b"".join(chunks)


_DATA_FIELDS = ("base64_data", "hex_data", "data")


def _extract_data_and_report(payload: dict) -> Tuple[Any, Optional[list]]:
    """Pull the random bytes blob and the optional self-testing report.

    Real SeQRNG responses look like::

        {"success": {"base64_data": "...", "self_testing_report": [...], "input": {...}}}

    Errors may surface under ``error`` with a message instead.
    """
    if not isinstance(payload, dict):
        raise RuntimeError(f"Unexpected SeQRNG response (not an object): {payload!r}")

    if "error" in payload and "success" not in payload:
        raise RuntimeError(f"SeQRNG error: {payload['error']}")

    body = payload.get("success", payload)
    if not isinstance(body, dict):
        raise RuntimeError(f"Unexpected SeQRNG response body: {body!r}")

    for field in _DATA_FIELDS:
        if field in body:
            return body[field], body.get("self_testing_report")

    raise RuntimeError(
        f"No data field found in SeQRNG response (expected one of {_DATA_FIELDS}): {payload!r}"
    )


def summarize_report(report: Optional[list]) -> dict:
    """Flatten the list-of-dicts self-testing report into a single dict."""
    if not report:
        return {}
    flat: dict = {}
    for entry in report:
        if isinstance(entry, dict):
            flat.update(entry)
    return flat


class SeQRNGAPI:
    """Thin wrapper over the SeQRNG HTTPS API (POST /api/v1/get_data)."""

    def __init__(self, cfg: SeQRNGConfig, token: Optional[str] = None):
        self.cfg = cfg
        self._token = token or _require_token()
        self._session = requests.Session()
        self._session.headers.update(
            {
                "Authorization": f"Bearer {self._token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            }
        )
        self.last_report: Optional[list] = None

    def _post(self, body: dict) -> dict:
        resp = self._session.post(
            self.cfg.endpoint,
            json=body,
            timeout=self.cfg.timeout,
            verify=self.cfg.verify_ssl,
        )
        resp.raise_for_status()
        return resp.json()

    def fetch_chunk(
        self,
        package_size: Optional[int] = None,
        package_total: Optional[int] = None,
    ) -> bytes:
        """One HTTP call. Returns ``package_size * package_total`` bytes.

        The last self-testing report (if requested) is available via
        ``self.last_report``.
        """
        body = {
            "request_type": "data",
            "package_size": str(package_size or self.cfg.package_size),
            "package_total": str(package_total or self.cfg.package_total),
            "output_type": self.cfg.output_type,
            "self_testing_report": self.cfg.self_testing_report,
        }
        payload = self._post(body)
        data, report = _extract_data_and_report(payload)
        self.last_report = report
        return _decode_output(data, self.cfg.output_type)

    def prefetch_to_file(
        self,
        path: Path,
        total_bytes: Optional[int] = None,
        reports_path: Optional[Path] = None,
    ) -> int:
        target = total_bytes or self.cfg.total_bytes
        per_call = self.cfg.bytes_per_request
        path.parent.mkdir(parents=True, exist_ok=True)
        if reports_path is None:
            reports_path = path.with_suffix(path.suffix + ".reports.jsonl")
        written = 0
        calls = 0
        total_calls = (target + per_call - 1) // per_call
        with path.open("wb") as fh, reports_path.open("w") as rfh:
            while written < target:
                chunk = self.fetch_chunk()
                remaining = target - written
                if len(chunk) > remaining:
                    chunk = chunk[:remaining]
                fh.write(chunk)
                written += len(chunk)
                calls += 1
                if self.last_report is not None:
                    rfh.write(
                        json.dumps(
                            {
                                "call": calls,
                                "bytes_written": written,
                                "report": self.last_report,
                            }
                        )
                        + "\n"
                    )
                if calls == 1 or calls % 10 == 0 or written >= target:
                    log.info(
                        "prefetch: %d/%d calls, %d / %d bytes (%.1f%%)",
                        calls,
                        total_calls,
                        written,
                        target,
                        100.0 * written / target,
                    )
        return written


class CachedQRNGSource(EntropySource):
    """Sequential reader over a pre-cached QRNG blob on disk."""

    name = "qrng_cached"

    def __init__(self, path: Path):
        self.path = Path(path)
        if not self.path.exists():
            raise FileNotFoundError(
                f"QRNG cache not found at {self.path}. "
                "Run `python -m src.entropy.seqrng_client --prefetch` first."
            )
        self._fh = self.path.open("rb")
        self._size = self.path.stat().st_size

    def read(self, n: int) -> bytes:
        data = self._fh.read(n)
        if len(data) < n:
            raise EntropyExhausted(
                f"QRNG cache exhausted: requested {n}, got {len(data)} "
                f"(cache size {self._size} bytes)"
            )
        return data

    def reset(self) -> None:
        self._fh.seek(0)

    def close(self) -> None:
        self._fh.close()

    def __del__(self):
        try:
            self._fh.close()
        except Exception:
            pass


def open_qrng_source(config_path: Path = _DEFAULT_CONFIG) -> CachedQRNGSource:
    cfg = SeQRNGConfig.load(config_path)
    return CachedQRNGSource(cfg.cache_path)


def _cli() -> int:
    parser = argparse.ArgumentParser(description="SeQRNG client utilities")
    parser.add_argument(
        "--prefetch",
        action="store_true",
        help="Download total_bytes of entropy and store them in the cache file",
    )
    parser.add_argument(
        "--ping",
        action="store_true",
        help="Fetch one small chunk (8 bytes) to verify connectivity",
    )
    parser.add_argument(
        "--total-bytes",
        type=int,
        default=None,
        help="Override total_bytes for prefetch",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=_DEFAULT_CONFIG,
        help="Path to seqrng.yaml",
    )
    args = parser.parse_args()

    if not (args.ping or args.prefetch):
        parser.print_help()
        return 1

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    cfg = SeQRNGConfig.load(args.config)
    api = SeQRNGAPI(cfg)

    if args.ping:
        pkg = api.fetch_chunk(package_size=8, package_total=1)
        print(f"OK: received {len(pkg)} bytes from {cfg.endpoint}")
        print(f"    bytes (hex): {pkg.hex()}")
        summary = summarize_report(api.last_report)
        if summary:
            stats = summary.get("Statistics", {})
            ety = stats.get("ETY")
            vis = stats.get("VIS")
            g2c = stats.get("G2C")
            print(f"    self-test: ETY={ety} VIS={vis} G2C={g2c} PKG={summary.get('PKG')}")
        return 0

    target = cfg.cache_path
    written = api.prefetch_to_file(target, args.total_bytes)
    print(f"Wrote {written} bytes to {target}")
    return 0


if __name__ == "__main__":
    sys.exit(_cli())
