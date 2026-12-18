"""Minimal 5-field cron: minute hour day-of-month month day-of-week.

Supports ``*``, ``*/n``, ``a-b``, ``a-b/n`` and comma lists. When both
day-of-month and day-of-week are restricted they use OR semantics
(Vixie cron behaviour); otherwise the restricted field(s) must match.
Day-of-week ``7`` is an alias for Sunday (``0``).
"""
from datetime import datetime, timedelta


def _parse_field(spec, lo, hi):
    """Parse one cron field into a set of ints in ``[lo, hi]``.

    Raises :class:`ValueError` on malformed or out-of-range input.
    """
    values = set()
    for part in str(spec).split(","):
        part = part.strip()
        if not part:
            raise ValueError(f"empty cron field part in {spec!r}")
        step = 1
        if "/" in part:
            base, step_s = part.split("/", 1)
            try:
                step = int(step_s)
            except ValueError:
                raise ValueError(f"invalid cron step: {part!r}") from None
            if step <= 0:
                raise ValueError("cron step must be positive")
        else:
            base = part
        if base == "*":
            start, end = lo, hi
        elif "-" in base:
            bounds = base.split("-", 1)
            try:
                start, end = int(bounds[0]), int(bounds[1])
            except ValueError:
                raise ValueError(f"invalid cron range: {part!r}") from None
        else:
            try:
                start = end = int(base)
            except ValueError:
                raise ValueError(f"invalid cron value: {part!r}") from None
            if "/" in part:
                end = hi
        if start < lo or end > hi or start > end:
            raise ValueError(f"cron field out of range: {part!r} ({lo}-{hi})")
        values.update(range(start, end + 1, step))
    return values


class CronExpr:
    """A parsed 5-field cron expression.

    Field sets are exposed as ``minute``/``hour``/``dom``/``month``/``dow``
    (with plural/long-name aliases pointing at the same sets).
    """

    def __init__(self, expr):
        fields = str(expr).strip().split()
        if len(fields) != 5:
            raise ValueError(
                "cron expression needs 5 fields: minute hour dom month dow")
        self.expr = expr if isinstance(expr, str) else str(expr)
        self.text = self.expr
        self.original = self.expr
        self.minute = _parse_field(fields[0], 0, 59)
        self.hour = _parse_field(fields[1], 0, 23)
        self.dom = _parse_field(fields[2], 1, 31)
        self.month = _parse_field(fields[3], 1, 12)
        dow = _parse_field(fields[4], 0, 7)
        self.dow = {0 if d == 7 else d for d in dow}  # Sunday 7 -> 0
        # Aliases (same set objects) for callers using other spellings.
        self.minutes = self.minute
        self.hours = self.hour
        self.doms = self.dom
        self.day_of_month = self.dom
        self.months = self.month
        self.dows = self.dow
        self.day_of_week = self.dow
        self.dom_restricted = fields[2] != "*"
        self.dow_restricted = fields[4] != "*"
        self.fields = list(fields)

    def __str__(self):
        return self.expr

    def __repr__(self):
        return f"CronExpr({self.expr!r})"

    def matches(self, dt):
        """True if ``dt`` (a datetime) matches this expression."""
        if (dt.minute not in self.minute or dt.hour not in self.hour
                or dt.month not in self.month):
            return False
        dom_ok = dt.day in self.dom
        dow_ok = (dt.weekday() + 1) % 7 in self.dow  # Python Mon=0 -> cron Sun=0
        if self.dom_restricted and self.dow_restricted:
            return dom_ok or dow_ok
        return dom_ok and dow_ok

    def next_after(self, after):
        """First minute-aligned datetime strictly after ``after`` matching
        this expression, searching at most 366 days. ``None`` if none."""
        t = after.replace(second=0, microsecond=0) + timedelta(minutes=1)
        limit = t + timedelta(days=366)
        while t <= limit:
            if self.matches(t):
                return t
            t += timedelta(minutes=1)
        return None


def parse_cron(expr):
    """Parse ``expr`` into a :class:`CronExpr` (ValueError if invalid)."""
    if isinstance(expr, CronExpr):
        return expr
    return CronExpr(expr)


def next_fire(expr, after=None):
    """Next fire time for ``expr`` strictly after ``after`` (default now)."""
    return parse_cron(expr).next_after(after or datetime.now())
