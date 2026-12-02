"""Evidence organization: redacted, hashed, per-finding files under evidence/<program>/F<id>/."""

from __future__ import annotations

import hashlib
import re
import shutil
from collections.abc import Iterable, Mapping
from pathlib import Path

from .errors import StateError
from .findings import Evidence, FindingsRepo
from .httpclient import HttpResult

SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "proxy-authorization",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-xsrf-token",
    }
)
_BODY_PATTERNS = (
    (re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"), "[REDACTED_JWT]"),
    (re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"), "[REDACTED_AWS_KEY_ID]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer [REDACTED]"),
)


def redact_headers(headers: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    return [(k, "[REDACTED]" if k.lower() in SENSITIVE_HEADERS else v) for k, v in headers]


def redact_text(text: str) -> str:
    for rx, repl in _BODY_PATTERNS:
        text = rx.sub(repl, text)
    return text


def _slug(label: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9_-]+", "-", label).strip("-").lower()
    return slug[:60] or "item"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class EvidenceStore:
    def __init__(self, root: str | Path, repo: FindingsRepo) -> None:
        self.root = Path(root).resolve()
        self.repo = repo

    def _dir(self, finding_id: int) -> Path:
        self.repo.get(finding_id)  # must exist (and belong to this program)
        program_dir = self.repo.program.replace("/", "__")
        d = (self.root / program_dir / f"F{finding_id}").resolve()
        if self.root not in d.parents:
            raise StateError("evidence path escapes the evidence root")
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _next_name(self, d: Path, label: str, ext: str) -> Path:
        n = len(list(d.iterdir())) + 1
        return d / f"{n:02d}-{_slug(label)}{ext}"

    def save_exchange(
        self,
        finding_id: int,
        result: HttpResult,
        *,
        label: str,
        request_headers: Mapping[str, str] | None = None,
        description: str = "",
        redact: bool = True,
    ) -> Evidence:
        """Write a request/response transcript (redacted by default) and register it."""
        d = self._dir(finding_id)
        req_headers = list((request_headers or {}).items())
        resp_headers = list(result.headers)
        body = result.text
        if redact:
            req_headers, resp_headers = redact_headers(req_headers), redact_headers(resp_headers)
            body = redact_text(body)
        lines = [f"{result.method} {result.request_url}"]
        lines += [f"{k}: {v}" for k, v in req_headers]
        lines += ["", f"HTTP {result.status}  (final: {result.final_url}, {result.elapsed:.2f}s)"]
        lines += [f"{k}: {v}" for k, v in resp_headers]
        if result.redirects:
            lines += ["", "# redirects: " + " -> ".join(h.url for h in result.redirects)]
        lines += ["", body]
        path = self._next_name(d, label, ".http.txt")
        path.write_text("\n".join(lines), encoding="utf-8")
        return self._register(finding_id, path, description or label)

    def add_file(self, finding_id: int, source: str | Path, description: str = "") -> Evidence:
        """Copy a screenshot/HAR/etc. into the finding's evidence folder (not redacted)."""
        src = Path(source)
        if not src.is_file():
            raise StateError(f"evidence file not found: {src}")
        d = self._dir(finding_id)
        dest = self._next_name(d, src.stem, src.suffix.lower())
        shutil.copy2(src, dest)
        return self._register(finding_id, dest, description or src.name)

    def _register(self, finding_id: int, path: Path, description: str) -> Evidence:
        rel = path.relative_to(self.root).as_posix()
        return self.repo.add_evidence(finding_id, rel, sha256_file(path), description)

    def verify(self, finding_id: int) -> list[str]:
        """Return problems: missing files or hash mismatches."""
        problems: list[str] = []
        for ev in self.repo.get(finding_id).evidence:
            p = self.root / ev.rel_path
            if not p.is_file():
                problems.append(f"missing: {ev.rel_path}")
            elif sha256_file(p) != ev.sha256:
                problems.append(f"hash mismatch: {ev.rel_path}")
        return problems
