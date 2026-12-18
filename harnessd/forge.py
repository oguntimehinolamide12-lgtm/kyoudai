"""Skill Forge v2 — draft skills from finished tasks, shadow-eval, promote.

Drafts are inert files under ``<base>/skill_drafts/<id>/SKILL.md``. Promotion
copies a passing draft to ``<base>/skills/<id>/SKILL.md``. Shadow eval is
structural only (``structural_only=True``, ``corpus_gated=False``): it checks
the draft's sections/length/secrets and counts corpus cases sharing terms
with the draft, but real shadow execution is not performed here. Promotion
requires a passing ``eval.json`` beside the draft.
"""
import json
import os
import re
import time
from pathlib import Path


def _slug(s):
    return re.sub(r"[^a-z0-9]+", "-", str(s).lower()).strip("-")[:48] or "task"


def _step_label(step):
    """Tool label for one recorded step (dict or plain string)."""
    if isinstance(step, dict):
        for key in ("tool_name", "tool", "name", "kind"):
            value = step.get(key)
            if value:
                return str(value)
        return "?"
    if step is None:
        return "?"
    return str(step)


class SkillForge:
    def __init__(self, base_dir):
        self.base = Path(base_dir)
        self.drafts_dir = self.base / "skill_drafts"
        self.promoted_dir = self.base / "skills"
        self.drafts_dir.mkdir(parents=True, exist_ok=True)
        self.promoted_dir.mkdir(parents=True, exist_ok=True)

    def draft_from_task(self, task, steps):
        task = task if isinstance(task, dict) else {}
        task_id = str(task.get("task_id") or "task")
        goal = str(task.get("goal") or "")
        name = _slug(goal or task_id)
        safe_task_id = (
            re.sub(r"[^a-z0-9\-_]+", "-", task_id.lower()).strip("-") or "task"
        )
        draft_id = f"{safe_task_id}-{name}"
        lines = [_step_label(t) for t in (steps or [])]
        body = (
            f"---\nname: {name}\ndescription: Drafted from {task_id}: "
            f"{goal[:120]}\ntags: [draft, forged]\n---\n\n"
            f"# {name}\n\n## When to use\n{goal}\n\n"
            f"## Procedure (from {task_id} outcome: {task.get('status') or ''})\n"
            + "".join(f"{i + 1}. {t}\n" for i, t in enumerate(lines))
            + f"\n## Outcome\n{task.get('outcome') or ''}\n\n"
            f"Status: DRAFT — requires shadow eval + human promotion.\n")
        path = self.drafts_dir / draft_id / "SKILL.md"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
        return {"id": draft_id, "name": name, "path": str(path), "status": "draft"}

    def list_drafts(self):
        out = []
        if self.drafts_dir.is_dir():
            for d in sorted(self.drafts_dir.iterdir()):
                if d.is_dir() and (d / "SKILL.md").is_file():
                    out.append({"id": d.name, "path": str(d / "SKILL.md"),
                                "status": "draft"})
        return out

    def shadow_eval(self, draft_id):
        """Structural shadow eval: section/length/secret checks + corpus
        term overlap (>= 2 shared terms of length >= 4). Writes eval.json
        beside SKILL.md."""
        safe = Path(str(draft_id)).name
        src = self.drafts_dir / safe / "SKILL.md"
        if not safe or not src.is_file():
            return {"error": "NOT_FOUND", "id": safe}
        text = src.read_text(encoding="utf-8", errors="replace")
        checks = {
            "has_when": "## When to use" in text,
            "has_procedure": "## Procedure" in text,
            "has_outcome": "## Outcome" in text,
            "length_ok": 200 <= len(text) <= 20000,
            "no_secrets": not re.search(r"(?i)(password|api[_-]?key|secret)\s*[:=]\s*\S+", text),
        }
        terms = {w for w in re.findall(r"[a-z0-9_]+", text.lower()) if len(w) >= 4}
        corpus_dir = self.base.parent / "corpus" / "cases"
        if not corpus_dir.is_dir():
            corpus_dir = Path(__file__).resolve().parent.parent / "corpus" / "cases"
        matches = 0
        if corpus_dir.is_dir():
            for case in sorted(corpus_dir.glob("*.json")):
                try:
                    raw = case.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                try:
                    data = json.loads(raw)
                except ValueError:
                    continue
                if isinstance(data, dict):
                    prompt = data.get("prompt") or data.get("title") or ""
                    case_text = str(prompt).lower() if prompt else raw.lower()
                else:
                    case_text = raw.lower()
                shared = sum(1 for t in terms if t in case_text)
                if shared >= 2:
                    matches += 1
        verdict = "pass" if all(checks.values()) else "fail"
        import hashlib as _hashlib
        result = {"id": safe, "checks": checks, "corpus_matches": matches,
                  "structural_only": True, "corpus_gated": False,
                  "content_sha256": _hashlib.sha256(src.read_bytes()).hexdigest(),
                  "verdict": verdict, "evaluated_ms": int(time.time() * 1000)}
        (src.parent / "eval.json").write_text(
            json.dumps(result, indent=1), encoding="utf-8")
        return result

    def promote(self, draft_id):
        safe = Path(str(draft_id)).name
        src = self.drafts_dir / safe / "SKILL.md"
        if not safe or not src.is_file():
            return {"error": "NOT_FOUND", "id": safe}
        eval_path = self.drafts_dir / safe / "eval.json"
        if not eval_path.is_file():
            return {"error": "EVAL_REQUIRED", "id": safe,
                    "message": "run shadow eval before promotion"}
        try:
            ev = json.loads(eval_path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            ev = {}
        if not isinstance(ev, dict):
            ev = {}
        if ev.get("verdict") != "pass":
            return {"error": "EVAL_NOT_PASSED", "id": safe, "eval": ev}
        # Bind eval to current draft bytes (marketplace pattern): a
        # swapped SKILL.md after eval must not promote.
        import hashlib as _hashlib
        if ev.get("content_sha256") != _hashlib.sha256(src.read_bytes()).hexdigest():
            return {"error": "EVAL_NOT_BOUND", "id": safe,
                    "message": "eval not bound to current draft content; re-run shadow eval"}
        dst = self.promoted_dir / safe / "SKILL.md"
        dst.parent.mkdir(parents=True, exist_ok=True)
        text = src.read_text(encoding="utf-8")
        tmp = dst.parent / f".SKILL.md.{os.getpid()}.tmp"
        try:
            tmp.write_text(text, encoding="utf-8")
            os.replace(tmp, dst)
        finally:
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass
        return {"ok": True, "id": safe, "path": str(dst), "status": "promoted"}
