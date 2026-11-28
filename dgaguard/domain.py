"""Domain normalisation and extraction helpers.

Models only look at the *registered name* of a domain: the part an attacker
chooses when registering it. Subdomains (``www``) and public suffixes
(``.com``, ``.co.uk``, dynamic-DNS suffixes such as ``ddns.net``) are removed,
so ``mail.xjkq8vze2l.co.uk`` and ``xjkq8vze2l.com`` both become ``xjkq8vze2l``.
"""
from __future__ import annotations

import re

import tldextract

# Offline extractor: uses the public-suffix snapshot bundled with tldextract,
# so the tool never needs network access at run time. Private suffixes
# (ddns.net, sa.com, ...) are included because DGAs often hide under them.
_EXTRACT = tldextract.TLDExtract(
    suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True
)

DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:xn--[a-z0-9-]{1,59}|[a-z]{2,63})\b",
    re.IGNORECASE,
)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def clean(domain: str) -> str:
    """Lower-case and strip scheme, path, port and trailing dot."""
    d = domain.strip().lower()
    d = re.sub(r"^[a-z][a-z0-9+.-]*://", "", d)
    d = d.split("/")[0].split("?")[0].split(":")[0]
    return d.strip(".")


def normalise(domain: str) -> tuple[str, str]:
    """Return ``(registered_name, suffix)`` for a domain or URL."""
    d = clean(domain)
    if not d:
        return "", ""
    ext = _EXTRACT(d)
    if not ext.suffix and "." in d:
        # Unknown TLD (a brand-new gTLD, or a reserved one such as .test):
        # treat the last label as the suffix rather than as the name.
        parts = d.split(".")
        return parts[-2], parts[-1]
    label = ext.domain or d.split(".")[0]
    return label, ext.suffix


# Names a bot cannot use for command-and-control on the internet: no dot
# (browser intranet probes, e.g. Chrome's random single-label lookups),
# reverse lookups and local-network suffixes.
_LOCAL_SUFFIXES = (".arpa", ".local", ".lan", ".home", ".internal", ".localdomain", ".corp")


def is_internet_name(domain: str) -> bool:
    d = clean(domain)
    if "." not in d or IPV4_RE.fullmatch(d):
        return False
    return not d.endswith(_LOCAL_SUFFIXES)


def extract_domains(text: str) -> list[str]:
    """Find domain-like tokens in free text (e.g. a line of a DNS log)."""
    out = []
    for m in DOMAIN_RE.finditer(text):
        tok = m.group(0).lower()
        if IPV4_RE.fullmatch(tok):
            continue
        # Skip tokens whose suffix is not a real public suffix (e.g. "query.log").
        if _EXTRACT(tok).suffix:
            out.append(tok)
    return out
