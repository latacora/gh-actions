#!/usr/bin/env python3
"""Read a network link's systemd-resolved DNS configuration from D-Bus, not from text.

`resolvectl status` output is meant for humans: it wraps long domain lists over
indented continuation lines, so a line-oriented match on `Link N (tailscale0):`
counts the first token or two and reports 238 domains as 1. `resolvectl --json=`
exists, but on systemd 255 (Ubuntu noble) it is documented only for `monitor`,
`show-cache` and `show-server-state` -- none of which print a link's domain list.
The typed source for that is the org.freedesktop.resolve1.Link interface, which is
what resolvectl itself reads, and which busctl emits as JSON.

Two properties decide whether a split-DNS setup is intact:

  Domains       a(sb) -- (domain, routing-only). systemd-resolved pins a lookup to
                one link only when a *routing* domain matches. With none
                installed, two links that both carry DefaultRoute are co-equal
                scopes and every lookup races between them.
  DefaultRoute  b     -- read directly rather than inferred from the
                `+DefaultRoute` string that `resolvectl status` renders it as.

Usage:
  link_dns.py                     dump every link's config as JSON
  link_dns.py --count IFACE       print the number of routing domains on IFACE,
                                  or -1 if the configuration could not be read
  link_dns.py --domains IFACE     print IFACE's routing domains, one per line

`--count` distinguishes -1 from 0 deliberately: "the query failed" and "the link
has no routing domains" must not collapse into one number, or a broken probe is
indistinguishable from a broken configuration.

When D-Bus cannot be read at all, `routing_domains` falls back to `resolvectl
domain IFACE`, whose output is one line per link rather than the columnised,
continuation-wrapped block that `resolvectl status` produces. That is still text
parsing, so it is the second choice -- but a second reading beats no reading,
because "unreadable" is what turns a failed pin into a silent one.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import platform
import shutil
import subprocess
import sys
from pathlib import Path

RESOLVE1 = "org.freedesktop.resolve1"
LINK_IFACE = "org.freedesktop.resolve1.Link"


def capture(cmd: list[str]) -> subprocess.CompletedProcess:
    """subprocess.run, treating a missing command as a failed one.

    Without this, running any of this on a macOS or Windows runner -- where
    `resolvectl` simply does not exist -- ends in a FileNotFoundError traceback,
    which answers the question "is the DNS configuration what we asked for" about
    as badly as it can be answered. 127 is the shell's own status for it.
    """
    try:
        return subprocess.run(cmd, capture_output=True, text=True)
    except (FileNotFoundError, PermissionError) as exc:
        return subprocess.CompletedProcess(cmd, 127, "", f"{cmd[0]}: {exc}")


def unsupported_reason() -> str | None:
    """Why this host cannot be pinned, or None if it can.

    Everything here is specific to Linux with systemd-resolved: routing domains
    are a resolved concept, and the bug being worked around is a resolved
    scope-selection race. macOS and Windows resolve tailnet names by other means
    entirely and have no equivalent to configure, so there is nothing to do and
    no way to do it -- and saying so is much better than a traceback or, worse,
    a silent success.
    """
    system = platform.system()
    if system != "Linux":
        return (f"this action needs Linux with systemd-resolved; "
                f"the runner is {system or 'an unknown platform'}")
    if shutil.which("resolvectl") is None:
        return ("resolvectl is not installed, so this host is not using "
                "systemd-resolved (a container, Alpine, or plain resolv.conf)")
    return None


def ifindex(iface: str) -> int | None:
    try:
        return int(Path(f"/sys/class/net/{iface}/ifindex").read_text().strip())
    except (OSError, ValueError):
        return None


def _unwrap(node):
    """Strip busctl's {"type": ..., "data": ...} envelopes wherever they appear.

    busctl's JSON nests a type tag around every variant, and the exact depth has
    changed between systemd versions. Rather than hardcode a shape, peel any
    envelope we meet and let the caller work with plain values.

    Deliberately does *not* collapse single-element lists: a Domains list holding
    exactly one (name, routing-only) struct would collapse into the struct itself,
    and the caller would then read the name and the boolean as two separate
    entries and report zero routing domains -- wrong in the direction that looks
    like a working configuration is broken. The one place a collapse is right,
    GetAll's outer a{sv} container, is handled explicitly by the caller.
    """
    while isinstance(node, dict) and set(node) >= {"type", "data"}:
        node = node["data"]
    if isinstance(node, dict):
        return {k: _unwrap(v) for k, v in node.items()}
    if isinstance(node, list):
        return [_unwrap(v) for v in node]
    return node


def _addr_str(node) -> str | None:
    """Render resolve1's (family, address-bytes[, port, name]) struct as an address.

    CurrentDNSServer is (iay) and CurrentDNSServerEx is (iayqs): the address is a
    byte array, not a string, so it has to be assembled rather than matched for
    dots.
    """
    if not isinstance(node, (list, tuple)) or len(node) < 2:
        return None
    raw = node[1]
    if not isinstance(raw, (list, tuple)) or not raw:
        return None
    try:
        return str(ipaddress.ip_address(bytes(raw)))
    except (ValueError, TypeError):
        return None


def _escaped_path(idx: int) -> str:
    """The link object path, escaped the way sd-bus escapes labels.

    Only a fallback. sd-bus hex-escapes any non-alphanumeric character, and also a
    leading digit, so ifindex 2 is `_32` -- not `_2`, which is what a first guess
    at this produces and what resolved rejects as `Unknown object`.
    """
    label = "".join(ch if ch.isalnum() and not (i == 0 and ch.isdigit())
                    else f"_{ord(ch):02x}"
                    for i, ch in enumerate(str(idx)))
    return f"/org/freedesktop/resolve1/link/{label}"


def link_path(idx: int) -> str:
    """Ask resolved for the link's object path instead of constructing it."""
    proc = capture(
        ["busctl", "--json=short", "call", RESOLVE1, "/org/freedesktop/resolve1",
         "org.freedesktop.resolve1.Manager", "GetLink", "i", str(idx)])
    if proc.returncode == 0:
        try:
            path = _unwrap(json.loads(proc.stdout))
        except json.JSONDecodeError:
            path = None
        if isinstance(path, list) and len(path) == 1:
            path = path[0]
        if isinstance(path, str) and path.startswith("/"):
            return path
    # GetLink fails for links resolved does not manage (docker0 and friends); try
    # the escaped form before giving up, so a systemd whose Manager API differs
    # still yields a reading.
    return _escaped_path(idx)


def link_config(iface: str, show_raw: bool = False) -> dict | None:
    idx = ifindex(iface)
    if idx is None:
        return None
    proc = capture(
        ["busctl", "--json=short", "call", RESOLVE1, link_path(idx),
         "org.freedesktop.DBus.Properties", "GetAll", "s", LINK_IFACE])
    if proc.returncode != 0:
        print(f"  busctl failed for {iface}: {proc.stderr.strip()}", file=sys.stderr)
        return None
    if show_raw:
        print(f"--- raw busctl payload for {iface} ---", file=sys.stderr)
        print(proc.stdout[:4000], file=sys.stderr)
    try:
        props = _unwrap(json.loads(proc.stdout))
    except json.JSONDecodeError as exc:
        print(f"  unparseable busctl JSON for {iface}: {exc}", file=sys.stderr)
        return None
    # GetAll returns a{sv}, which busctl wraps as a one-element list holding the
    # property dictionary. This is the only place collapsing a single-element list
    # is correct; see _unwrap.
    if isinstance(props, list) and len(props) == 1:
        props = props[0]
    if not isinstance(props, dict):
        return None

    # Domains is a(sb): a list of (name, routing-only) pairs.
    routing, search = [], []
    for entry in props.get("Domains") or []:
        if isinstance(entry, (list, tuple)) and len(entry) == 2:
            name, route_only = entry
            (routing if route_only else search).append(name)
    return {
        "interface": iface,
        "ifindex": idx,
        "default_route": props.get("DefaultRoute"),
        "routing_domains": sorted(routing),
        "search_domains": sorted(search),
        "routing_domain_count": len(routing),
        "current_dns_server": _addr_str(props.get("CurrentDNSServerEx"))
                              or _addr_str(props.get("CurrentDNSServer")),
    }


def normalise(domain: str) -> str:
    """A domain in the form domains are compared in: no `~`, no trailing dot, lowercase.

    DNS names are case-insensitive, resolvectl takes `~domain` but stores and
    prints `domain`, and the netmap's names carry a trailing dot. Comparing
    unnormalised strings would report a correctly installed domain as missing.
    """
    return domain.lstrip("~").rstrip(".").lower()


def routing_domains_text(iface: str) -> set[str] | None:
    """Read a link's routing domains from `resolvectl domain IFACE`.

    Returns None if the command fails, which is distinct from an empty set: a
    link with no routing domains is a valid, and diagnostic, reading.

    Parsing takes everything after the first colon of `Link 5 (tailscale0): ~a ~b`
    and keeps the `~`-prefixed tokens, so it does not care whether a long list
    wraps.
    """
    proc = capture(["resolvectl", "domain", iface])
    if proc.returncode != 0:
        return None
    _, _, rest = proc.stdout.partition(":")
    return {normalise(token) for token in rest.split() if token.startswith("~")}


def routing_domains(iface: str) -> tuple[set[str] | None, str | None]:
    """A link's routing domains and where the reading came from.

    `(None, None)` means neither D-Bus nor resolvectl could be read at all.
    """
    cfg = link_config(iface)
    if cfg is not None:
        return {normalise(d) for d in cfg["routing_domains"]}, "d-bus"
    text = routing_domains_text(iface)
    if text is not None:
        return text, "resolvectl"
    return None, None


def interfaces() -> list[str]:
    try:
        return sorted(p.name for p in Path("/sys/class/net").iterdir())
    except OSError:
        return []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--count", metavar="IFACE",
                        help="print IFACE's routing-domain count, or -1 if unreadable")
    parser.add_argument("--domains", metavar="IFACE",
                        help="print IFACE's routing domains, one per line")
    parser.add_argument("--raw", action="store_true",
                        help="also dump the raw busctl payload to stderr")
    args = parser.parse_args(argv)

    # Not fatal here, unlike in pin_dns: reading is harmless, and the readings
    # below degrade to "unreadable" on their own. But say why, because -1 with no
    # explanation invites a hunt for a broken tailnet on a host that never had
    # systemd-resolved in the first place.
    reason = unsupported_reason()
    if reason:
        print(f"  {reason}", file=sys.stderr)

    if args.count:
        domains, _ = routing_domains(args.count)
        print(-1 if domains is None else len(domains))
        return 0
    if args.domains:
        domains, source = routing_domains(args.domains)
        if domains is None:
            print(f"  could not read {args.domains}'s DNS configuration", file=sys.stderr)
            return 1
        print(f"  read from {source}", file=sys.stderr)
        for domain in sorted(domains):
            print(domain)
        return 0
    out = [cfg for iface in interfaces()
           if iface != "lo" and (cfg := link_config(iface, show_raw=args.raw)) is not None]
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
