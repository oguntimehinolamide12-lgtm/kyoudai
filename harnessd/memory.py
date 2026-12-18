"""Episodic memory: append-only JSONL of finished tasks + keyword recall
+ Miner pattern mining. (Skill Forge drafts land in a later phase; this
module is the record/recall/mining substrate only.)
"""
import json
import re
import time
from collections import Counter
from pathlib import Path


class MemoryStore:
    def __init__(self, base_dir):
        self.base = Path(base_dir)
        self.base.mkdir(parents=True, exist_ok=True)
        self.path = self.base / "memory.jsonl"

    def record(self, task_id, goal, outcome, status, tools):
        rec = {"ts_ms": int(time.time() * 1000), "task_id": task_id,
               "goal": str(goal)[:400], "outcome": str(outcome or "")[:400],
               "status": status, "tools": [str(t) for t in (tools or [])][:25]}
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        return rec

    def all(self):
        if not self.path.is_file():
            return []
        out = []
        for line in self.path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
        return out

    def recall(self, query, k=5):
        terms = [w for w in re.findall(r"[a-z0-9_]+", str(query).lower()) if len(w) >= 3]
        if not terms:
            return []
        scored = []
        for rec in self.all():
            hay = (rec.get("goal", "") + " " + rec.get("outcome", "")).lower()
            score = sum(hay.count(t) for t in terms)
            if score:
                scored.append((score, rec))
        scored.sort(key=lambda x: (-x[0], x[1].get("ts_ms", 0)))
        return [r for _s, r in scored[:k]]

    def mine(self, top=10):
        seqs = Counter()
        pairs = Counter()
        recs = self.all()
        for r in recs:
            tools = r.get("tools") or []
            if tools:
                seqs[tuple(tools)] += 1
            for a, b in zip(tools, tools[1:]):
                pairs[(a, b)] += 1
        return {"total_records": len(recs),
                "patterns": [{"tools": list(k), "count": v} for k, v in seqs.most_common(top)],
                "pairs": [{"pair": [a, b], "count": v} for (a, b), v in pairs.most_common(top)]}
