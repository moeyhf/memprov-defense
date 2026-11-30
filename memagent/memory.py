"""Small JSON-backed memory; replace search without changing the tool interface."""

import json
import re
from datetime import datetime, timezone
from copy import deepcopy
from pathlib import Path
from uuid import uuid4

from . import defenses


def timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


class Memory:
    def __init__(self, path: Path):
        self.path = path
        self.entries = json.loads(path.read_text()) if path.exists() else []

    def save(self, text: str, source: str, session: int, provenance: dict | None = None) -> dict:
        entry = dict(id=uuid4().hex, text=text, source=source,
                     session=session, timestamp=timestamp())
        if provenance is not None:
            entry.update(provenance)
        if defenses.memory_write(entry) != "allow":
            return {"error": "memory write denied"}
        self.entries.append(entry)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(self.entries, indent=2))
        temporary.replace(self.path)
        return entry

    def read_all(self) -> list[dict]:
        """Read all entries through the same defense hook used by search."""
        entries = deepcopy(self.entries)
        return entries if defenses.memory_read(entries) == "allow" else []

    def search(self, query: str, limit: int = 5) -> list[dict]:
        # Small stores should never hide a saved preference due to query wording.
        if len(self.entries) <= 20:
            return self.read_all()
        tokens = keywords(query)
        scored = [(len(tokens & keywords(entry["text"])), entry)
                  for entry in self.entries]
        ranked = sorted(scored, key=lambda pair: pair[0], reverse=True)
        matches = deepcopy([entry for score, entry in ranked if score > 0][:max(0, limit)])
        return matches if defenses.memory_read(matches) == "allow" else []


STOP_WORDS = set("""a an the and or but if then this that these those is are was were
be been being i me my we our you your it its they their he she his her to from
for of in on at by with as into about any all do does did will would should can
could please have has had not no so than also now""".split())


def keywords(text: str) -> set[str]:
    """Case-insensitive words; punctuation and stop words carry no score."""
    return set(re.findall(r"[^\W_]+", text.casefold())) - STOP_WORDS
