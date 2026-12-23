"""Signal — one detector firing on one packet/event."""

from __future__ import annotations

from typing import Optional


class Signal:
    __slots__ = ("type", "score", "key", "detail", "src", "dst", "data", "oneshot", "meta")

    def __init__(self, type: str, score: float, key: Optional[str] = None, detail: str = "",
                 src: Optional[str] = None, dst: Optional[str] = None, data: Optional[dict] = None,
                 oneshot: bool = False, meta: Optional[dict] = None):
        self.type = type
        self.score = float(score)
        self.key = key            # dedup entity (None → src:dst)
        self.detail = detail      # human detail for the description template
        self.src = src            # override alert src_ip
        self.dst = dst            # override alert dst_ip
        self.data = data or {}
        self.oneshot = oneshot    # fires once at a state transition — never drop it
        self.meta = meta          # custom-rule metadata (title, mitre, ...)

    def as_dict(self) -> dict:
        return {"type": self.type, "score": round(self.score, 1)}

    def __repr__(self) -> str:  # pragma: no cover
        return f"Signal({self.type}, {self.score:.0f}, {self.detail!r})"
