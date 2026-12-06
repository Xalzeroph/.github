"""Per-inspection append-only result journal with exact snapshot identity."""

import json
import os
from pathlib import Path
from evidence import fingerprint, signature


class Journal:
    def __init__(self, path, snapshot, role):
        self.path = Path(path)
        self.identity = fingerprint({"snapshot": snapshot, "role": role, "implementation": signature()})
        self.results = {}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            with self.path.open(encoding="utf-8") as stream:
                for line in stream:
                    try:
                        entry = json.loads(line)
                    except ValueError:
                        continue
                    if entry["identity"] == self.identity:
                        row = entry["result"]
                        self.results[row["repository"]] = row
        temporary = self.path.with_suffix(".tmp")
        with temporary.open("w", encoding="utf-8") as stream:
            for result in self.results.values():
                stream.write(self.line(result))
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(self.path)

    def line(self, row):
        return json.dumps({"identity": self.identity, "result": row}, ensure_ascii=True, separators=(",", ":")) + "\n"

    def pending(self, records):
        return [record for record in records if self.results.get(record["repository"], {}).get("state") != "completed"]

    def append(self, row):
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(self.line(row))
            stream.flush()
            os.fsync(stream.fileno())
        self.results[row["repository"]] = row
