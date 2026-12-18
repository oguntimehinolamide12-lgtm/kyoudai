"""Intent routing: chat vs simple question vs ambiguous vs task.

First-class subsystem (v1 lesson: a greeting must never become a coding
task). Deterministic rules only; no model call in the classifier itself.
"""
import ast
import re

_VAGUE = re.compile(r"\b(fix it|do it|that thing|the thing|stuff|whatever|open that|handle it)\b", re.I)
_FILE_RE = re.compile(r"[\w./-]+\.(py|js|ts|tsx|jsx|go|rs|toml|md|json|html|css)\b")
_TASK_VERBS = re.compile(r"\b(fix|add|implement|refactor|write|delete|run|create|edit|remove|build)\b", re.I)


def classify(goal: str):
    """Returns (intent, question|None). intent in chat|chat_q|ambiguous|task.
    Precedence: greeting > arithmetic/question > ambiguous > task.
    Low confidence parks as ambiguous — never auto-defaults to task."""
    g = (goal or "").strip()
    words = g.split()
    if re.match(r"^(hi|hello|hey|yo|thanks|thank you|ok|okay|yes|no)\b", g, re.I) and len(words) <= 4:
        return "chat", None
    # Arithmetic fast-path only for pure arithmetic questions. A goal that
    # merely CONTAINS an expression ("run ... 40+2 and create sum.txt")
    # is a task — routing it chat_q caused a false 'done' with no work.
    if eval_arithmetic(g) is not None and not _TASK_VERBS.search(g) \
            and not _FILE_RE.search(g) and len(words) <= 8:
        return "chat_q", None
    if (g.endswith("?") or re.match(r"^(what|how|why|when|who|where|which|can|could|is|are|was|were|has|have|did|do|does|will|would|should)\b", g, re.I)) \
            and not _TASK_VERBS.search(g) and not _FILE_RE.search(g):
        return "chat_q", None
    if len(words) <= 2:
        return "ambiguous", "What specifically should I do? Give me the file, command, or outcome."
    if _VAGUE.search(g) and not _FILE_RE.search(g):
        return "ambiguous", "Which file or command does that refer to? Name it precisely."
    # Generic improvement asks with no concrete object ("make it better",
    # "improve this") park as ambiguous instead of editing at random.
    if re.match(r"^(make|improve|fix|enhance|clean up|polish)\b", g, re.I) \
            and len(words) <= 6 and not _FILE_RE.search(g) \
            and re.search(r"\b(it|this|that|better|work)\b", g, re.I):
        return "ambiguous", "Better how, and in which file? Name the file and the outcome."
    if len(words) <= 5 and g.endswith("?") and not re.search(r"\b[a-z_]+\.[a-z]{2,}\b|/", g):
        return "ambiguous", "Good question — which file or subsystem should I look at?"
    return "task", None


def _fmt_num(x):
    return str(int(x)) if float(x).is_integer() else str(round(float(x), 6))


def eval_arithmetic(goal):
    """Local arithmetic for chat questions. Returns '2 × 2 = 4' or None.
    AST-whitelist evaluation only — numbers and + - * / ** — never eval()."""
    g = str(goal or "")
    m = re.search(r"(\d+(?:\.\d+)?)\s*(multiplied by|divided by|plus|minus|times)\s*(\d+(?:\.\d+)?)", g, re.I)
    if m:
        a, op, b = float(m.group(1)), m.group(2).lower(), float(m.group(3))
        sym = {"multiplied by": "×", "times": "×", "divided by": "÷", "plus": "+", "minus": "−"}[op]
        try:
            val = {"multiplied by": a * b, "times": a * b, "divided by": a / b,
                   "plus": a + b, "minus": a - b}[op]
        except ZeroDivisionError:
            return None
        return f"{_fmt_num(a)} {sym} {_fmt_num(b)} = {_fmt_num(val)}"
    m = re.search(r"(\d+(?:\.\d+)?(?:\s*(?:[+\-*/]|\*\*)\s*\d+(?:\.\d+)?)+)", g)
    if not m:
        return None
    expr = m.group(1).strip()
    try:
        tree = ast.parse(expr, mode="eval")

        def ev(node):
            if isinstance(node, ast.Expression):
                return ev(node.body)
            if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
                return float(node.value)
            if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
                return -ev(node.operand)
            if isinstance(node, ast.BinOp):
                l, r = ev(node.left), ev(node.right)
                if isinstance(node.op, ast.Add):
                    return l + r
                if isinstance(node.op, ast.Sub):
                    return l - r
                if isinstance(node.op, ast.Mult):
                    return l * r
                if isinstance(node.op, ast.Div):
                    return l / r
                if isinstance(node.op, ast.Pow):
                    return l ** r
            raise ValueError("unsupported")

        return f"{expr} = {_fmt_num(ev(tree))}"
    except Exception:  # noqa: BLE001
        return None
