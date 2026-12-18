"""Tiny greeting helpers — demo fodder for Kyoudai tasks."""


def greet(name):
    name = str(name).strip()
    if not name:
        raise ValueError("name must not be empty")
    return f"Hello, {name}!"


def greet_formal(name, title="Mx"):
    return f"Good day, {title}. {greet(name)[7:]}"
