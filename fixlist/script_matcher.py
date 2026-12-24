"""Sandboxed execution for ``script`` classification rules.

A script rule lets a (moderator-authored) Python snippet decide whether a log
line matches. The snippet receives the line via the ``line`` variable and signals
a match by assigning ``result``:

    result = line.startswith("R2 ") and "evil" in line.lower()
    # or, explicitly:
    result = "MATCH" if some_condition else "NOMATCH"

``result`` is truthy / equal to ``"MATCH"`` (case-insensitive) -> MATCH; anything
else (falsy, ``"NOMATCH"``, or unset) -> NOMATCH.

Snippets are compiled with ``RestrictedPython.compile_restricted`` and executed in
a guarded namespace: no imports, no file/network access, no dunder/attribute
escapes. A curated set of pure builtins (``len``, ``any``, ``min`` ...) plus the
stdlib ``re`` module are exposed, so snippets can use regular expressions:

    m = re.search(r"C:\\\\Users\\\\([^\\\\]+)", line)
    result = bool(m) and m.group(1).startswith("ADMIN")

Built-in helpers (see :func:`_helpers`):

- about any string: ``looks_random(text, threshold=0.7)`` and ``randomness(text)``
  (``random_name_model``), ``stem(path)`` (the last part of a path without its
  extension, a folder's name for a folder path).
- about the current line, as the parser reads it (no arguments; ``""`` when the
  line has none): ``filepath()`` (the path file path rules compare, the Spor path in
  Spor logs), ``filepaths()`` (that and every parsed entry's path), ``filename()``,
  ``name()``, ``company()``, ``description()``, ``arguments()``, ``clsid()``,
  ``date()``, ``entry_type()``, ``not_signed()``. Whole-log scripts have no line:
  these return empty values there.

    result = any(looks_random(stem(path)) for path in filepaths())

An alert rule's script can also hand data to its description (``alert_text``): it
sets ``groups`` to a ``re`` match, a dict or a list of texts, or a list of those
for several hits; ``{1}``, ``{name}`` and ``{MATCH}`` in the description show them.

    m = re.search(r"Device, (?P<disk>\\S+), has a bad block", line)
    result = bool(m)
    groups = m

Residual risk: an in-process sandbox cannot hard-kill a CPU-bound loop, and the
exposed stdlib ``re`` can backtrack catastrophically (unlike the regex *rule type*,
which uses linear-time re2). :func:`evaluate_script` runs the snippet against
adversarial inputs under a wall-clock guard at save time and rejects slow ones, but
that guard cannot interrupt a regex that holds the GIL -- a pathological pattern
would instead hang the author's own save request (killed by Gunicorn's worker
timeout in production). Authoring is restricted to moderators, so the trust bar is
high to begin with; the same moderators can already author arbitrary regex rules.
"""

import builtins
import ntpath
import re
import threading
from typing import NamedTuple

from RestrictedPython import compile_restricted, safe_builtins
from RestrictedPython.Guards import (
    guarded_iter_unpack_sequence,
    guarded_unpack_sequence,
    safer_getattr,
)
from RestrictedPython.Eval import default_guarded_getitem, default_guarded_getiter

from . import random_name_model, regex_bench


# Augmented-assignment ops (``x += 1``) are compiled to a ``_inplacevar_`` call.
# Support the common, side-effect-free operators; reject anything exotic.
_INPLACE_OPS = {
    "+=": lambda a, b: a + b,
    "-=": lambda a, b: a - b,
    "*=": lambda a, b: a * b,
    "/=": lambda a, b: a / b,
    "//=": lambda a, b: a // b,
    "%=": lambda a, b: a % b,
    "**=": lambda a, b: a ** b,
    "&=": lambda a, b: a & b,
    "|=": lambda a, b: a | b,
    "^=": lambda a, b: a ^ b,
    ">>=": lambda a, b: a >> b,
    "<<=": lambda a, b: a << b,
}


def _inplacevar(op, var, expr):
    try:
        return _INPLACE_OPS[op](var, expr)
    except KeyError:
        raise NotImplementedError(f"Augmented assignment {op!r} is not allowed.")


# Wall-clock budget for a single snippet execution during validation. Snippets are
# simple line predicates; anything slower than this on benign input is rejected.
SCRIPT_TIMEOUT_MS = 50.0

_RESULT_VAR = "result"
_GROUPS_VAR = "groups"
_TIMEOUT_SENTINEL = object()


# Pure, side-effect-free builtins that are handy for line predicates but missing
# from RestrictedPython's default ``safe_builtins``. None of these can perform IO,
# import, or attribute escapes, so they are safe to expose directly.
_EXTRA_SAFE_BUILTINS = {
    _name: getattr(builtins, _name)
    for _name in (
        "any", "all", "min", "max", "sum", "enumerate", "reversed",
        "map", "filter", "list", "set", "dict",
    )
    if hasattr(builtins, _name)
}


def _build_builtins():
    builtins = dict(safe_builtins)
    builtins.update(_EXTRA_SAFE_BUILTINS)
    return builtins


def compile_script(source: str):
    """Compile a snippet into a restricted code object.

    Raises ``ValueError`` with a readable message on syntax or restriction errors.
    """
    if not source or not source.strip():
        raise ValueError("Script is empty.")
    try:
        return compile_restricted(source, "<script-rule>", "exec")
    except SyntaxError as exc:
        # RestrictedPython raises SyntaxError both for genuine syntax errors and
        # for disallowed constructs (imports, dunder access, etc.).
        raise ValueError(f"Invalid script: {exc}") from exc


_EXTENSION_RE = re.compile(r"\.[A-Za-z0-9]{1,5}$")
_PATH_SEPARATOR_RE = re.compile(r"[\\/]")


def stem(path) -> str:
    """The last part of `path` without its file extension; a folder's name for a
    folder path (a trailing backslash is ignored)."""
    text = str(path or "").strip().rstrip("\\/")
    return _EXTENSION_RE.sub("", _PATH_SEPARATOR_RE.split(text)[-1])


class _NoLine(NamedTuple):
    """The features of no line: what the line helpers read in whole-log scripts."""
    parsed_entries: tuple = ()
    filepath: str | None = None
    block_entries: tuple = ()


_NO_LINE = _NoLine()


def _helpers(text: str, features) -> dict:
    """The built-in functions of a script about `text`, a line whose parser
    output is `features` (an analyzer.LineFeatures; read from `text` on first
    use when None)."""
    cache = {}

    def read():
        if "features" not in cache:
            found = features
            if found is None:
                from .analyzer import line_features  # analyzer imports this module
                found = line_features(text.strip())
            entries = found.parsed_entries + found.block_entries
            cache["features"] = found
            cache["entry"] = entries[0] if entries else None
        return cache["features"], cache["entry"]

    def field(name):
        def get():
            entry = read()[1]
            return getattr(entry, name, "") if entry is not None else ""
        get.__name__ = name
        return get

    def filepath():
        found, entry = read()
        return found.filepath or (entry.filepath if entry is not None else "") or ""

    def filepaths():
        found, _entry = read()
        paths, seen = [], set()
        for path in [found.filepath] + [e.filepath for e in found.parsed_entries + found.block_entries]:
            if path and path.lower() not in seen:
                seen.add(path.lower())
                paths.append(path)
        return paths

    def filename():
        entry = read()[1]
        return (entry.filename if entry is not None else "") or ntpath.basename(filepath())

    def not_signed():
        entry = read()[1]
        return bool(entry is not None and entry.file_not_signed)

    helpers = {
        "looks_random": random_name_model.looks_random,
        "randomness": random_name_model.randomness,
        "stem": stem,
        "filepath": filepath,
        "filepaths": filepaths,
        "filename": filename,
        "not_signed": not_signed,
    }
    for name in ("name", "company", "description", "arguments", "clsid", "date", "entry_type"):
        helpers[name] = field(name)
    return helpers


def _make_globals(text: str, var_name: str = "line", features=None) -> dict:
    namespace = {
        "__builtins__": _build_builtins(),
        "_getattr_": safer_getattr,
        "_getitem_": default_guarded_getitem,
        "_getiter_": default_guarded_getiter,
        "_write_": lambda obj: obj,
        "_unpack_sequence_": guarded_unpack_sequence,
        "_iter_unpack_sequence_": guarded_iter_unpack_sequence,
        "_inplacevar_": _inplacevar,
        "re": re,
    }
    # A whole-log script has no line for the line helpers to read.
    namespace.update(_helpers(text, features if var_name == "line" else _NO_LINE))
    # Per-line rules read ``line``; whole-log rules read ``log``. The input text is
    # bound under the requested name.
    namespace[var_name] = text
    return namespace


def _interpret(result) -> bool:
    """Map a snippet's ``result`` value to a match/no-match boolean."""
    if isinstance(result, str):
        return result.strip().upper() == "MATCH"
    return bool(result)


def run_script(code, text: str, var_name: str = "line", features=None) -> tuple[bool, str | None]:
    """Execute a compiled snippet against ``text``.

    ``var_name`` is the variable the snippet reads its input from: ``"line"`` for
    per-line rules, ``"log"`` for whole-log rules. ``features`` is the line's
    analyzer.LineFeatures for the line helpers (read from ``text`` when needed
    and not given).

    Returns ``(matched, error)``. Any runtime exception is swallowed into a
    NOMATCH result with the error message, so a faulty rule can never break
    analysis of a log.
    """
    namespace = _make_globals(text, var_name, features)
    try:
        exec(code, namespace)
    except Exception as exc:  # noqa: BLE001 - untrusted code; never propagate
        return False, f"{type(exc).__name__}: {exc}"
    return _interpret(namespace.get(_RESULT_VAR)), None


def script_groups(code, text: str, var_name: str = "line", features=None):
    """What the snippet sets ``groups`` to on ``text`` (see ``alert_text``), or
    None. Runs the snippet again, so it is only asked of rules that matched and
    show data. Never raises."""
    namespace = _make_globals(text, var_name, features)
    try:
        exec(code, namespace)
    except Exception:  # noqa: BLE001 - untrusted code; never propagate
        return None
    return namespace.get(_GROUPS_VAR)


def _run_with_timeout(fn, timeout_ms: float):
    """Run ``fn`` in a daemon thread, returning its result or ``_TIMEOUT_SENTINEL``.

    A daemon thread is used so a runaway snippet can never block process or test
    suite exit. The thread is abandoned (not killed) on timeout -- acceptable
    because :func:`evaluate_script` only uses this to *reject* such snippets.
    """
    box = {}

    def _target():
        try:
            box["value"] = fn()
        except Exception as exc:  # noqa: BLE001
            box["error"] = exc

    thread = threading.Thread(target=_target, daemon=True)
    thread.start()
    thread.join(timeout_ms / 1000.0)
    if thread.is_alive():
        return _TIMEOUT_SENTINEL
    if "error" in box:
        raise box["error"]
    return box.get("value")


# Inputs designed to surface accidental blow-ups (long lines, many tokens) when a
# snippet is validated at save time: the same probes the regex check uses.
ADVERSARIAL_INPUTS = tuple(payload for _label, payload in regex_bench.ADVERSARIAL_INPUTS)


def evaluate_script(source: str, sample_lines=(), timeout_ms: float = SCRIPT_TIMEOUT_MS, var_name: str = "line") -> dict:
    """Validate a snippet for safe, reasonably fast execution.

    Compiles the snippet and runs it against adversarial + caller-supplied sample
    lines under a wall-clock guard. Returns a dict describing the outcome:

        {compile_ok, compile_error, runtime_error, timed_out, is_slow}

    The caller rejects the rule when ``compile_ok`` is False, ``runtime_error`` is
    set, or ``is_slow``/``timed_out`` is True.
    """
    result = {
        "compile_ok": False,
        "compile_error": None,
        "runtime_error": None,
        "timed_out": False,
        "is_slow": False,
    }

    try:
        code = compile_script(source)
    except ValueError as exc:
        result["compile_error"] = str(exc)
        return result
    result["compile_ok"] = True

    probes = list(ADVERSARIAL_INPUTS) + [str(s) for s in sample_lines]
    for probe in probes:
        outcome = _run_with_timeout(lambda: run_script(code, probe, var_name), timeout_ms)
        if outcome is _TIMEOUT_SENTINEL:
            result["timed_out"] = True
            result["is_slow"] = True
            return result
        _matched, error = outcome
        if error is not None:
            result["runtime_error"] = error
            return result

    return result
