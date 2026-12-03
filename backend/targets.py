"""Validation for target (program) input. Pure functions, no database access."""
import re

PROGRAM_NAME_RE = re.compile(r"^[a-z0-9_-]{1,64}$")
APEX_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")


class ValidationError(ValueError):
    pass


def validate_program_name(raw) -> str:
    name = (raw or "").strip().lower()
    if not PROGRAM_NAME_RE.match(name):
        raise ValidationError("program_name must be 1-64 chars of a-z, 0-9, '_' or '-'.")
    return name


def split_list(raw) -> list:
    if raw is None:
        return []
    if isinstance(raw, str):
        raw = raw.replace(",", "\n").splitlines()
    return [str(item).strip() for item in raw if str(item).strip()]


def strip_wildcard(value: str) -> str:
    """Reduce a wildcard scope to the bare domain it covers.

    Scopes are stored bare because matching (in_scope / _host_matches) already
    means "this domain AND all of its subdomains" -- so `*.pinterest.com`,
    `.pinterest.com` and `pinterest.com` are the same scope. Bug-bounty programs
    almost always express scope as a wildcard (`*.wien.gv.at`), so accept that
    form on input and normalise it to the bare apex (`wien.gv.at`). Storing the
    literal `*.` would break matching, since no host ever equals or ends with
    `.*.wien.gv.at`.
    """
    value = value.strip().lower()
    while value.startswith("*."):
        value = value[2:]
    return value.lstrip(".")


def as_wildcard(value):
    """Render a stored bare scope back in the wildcard form users enter it in.

    A bare scope already means "the domain AND all its subdomains", so showing
    `*.pinterest.com` is the honest display of what `pinterest.com` matches.
    Inverse of strip_wildcard and round-trips cleanly: the edit form is
    prefilled with `*.x`, which strip_wildcard turns back into `x` on submit.
    Accepts a single value or a list (mapped element-wise) so it can be used as
    a Jinja filter before `join`.
    """
    if isinstance(value, (list, tuple)):
        return [as_wildcard(v) for v in value]
    text = str(value).strip()
    if not text:
        return text
    return text if text.startswith("*.") else "*." + text


def normalize_apex_list(items, label: str) -> list:
    out, seen = [], set()
    for item in split_list(items):
        value = strip_wildcard(item)
        if "://" in value or "/" in value or ":" in value or " " in value:
            raise ValidationError(f"{label} must be bare domains, not URLs or paths: {item!r}")
        if not APEX_RE.match(value):
            raise ValidationError(f"{label} is not a valid domain: {item!r}")
        if value not in seen:
            seen.add(value)
            out.append(value)
    return out
