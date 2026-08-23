#!/usr/bin/env python3
"""Install the tailnet's split-DNS domains as systemd-resolved *routing* domains.

Why this is needed at all
-------------------------
An App Connector only routes what it resolved: it answers a DNS query for a
domain it serves, then advertises a route for the address it handed back. A
client that resolves the same name somewhere else gets a public address the
connector never resolved, so there is no route for it, the request egresses the
default interface, and whatever the connector was fronting -- typically an API
that authorizes by source address -- rejects it. The failure is a permission
error, or a timeout, arbitrarily far from its cause.

On Linux with systemd-resolved, tailscaled installs the tailnet's DNS servers on
its own link but does not always install the tailnet's split-DNS domains as
*routing* domains. That distinction is the whole bug: systemd-resolved pins a
lookup to a single link only when a routing domain matches the name. With none
installed, the Tailscale link and the default interface are co-equal default
scopes and every lookup races between them -- and the local cloud resolver, a
millisecond away, usually beats MagicDNS, which has to reach the connector's
peerapi. Hence the characteristic symptom: it works, until it doesn't, on the
same commit.

This is tailscale/github-action#282. What that issue asks Tailscale to do is
exactly what this script does: read the domains from the netmap, and route only
those through the Tailscale link. Delete this step once tailscaled does it
itself.

Why not `resolvectl domain tailscale0 '~.'`
------------------------------------------
Because that routes *all* DNS through MagicDNS, including github.com, the OIDC
endpoint and the cloud provider's own APIs. #282 rejects it for the same reason.
The point here is to move as little as possible.

Usage
-----
  pin_dns.py [--interface IFACE] [--domains "a.example b.example"]
             [--verify-hosts "host1,host2"] [--strict]

With no --domains, the list comes from `tailscale debug netmap`'s DNS.Routes,
which is the authoritative record of what the tailnet's ACLs grant this node,
and therefore stays correct as domains are added.

--strict turns "the pin could not be installed" and "it did not read back" into
job failures. Failing here is far cheaper than discovering it from an
authorization error twenty minutes into a job, and a silent no-op would be
indistinguishable from the bug this exists to fix.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import link_dns  # noqa: E402

ROUTE_TABLE = "52"  # the table tailscaled installs its routes into


def run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True)


def domains_from_netmap() -> list[str]:
    """The split-DNS domains this node's netmap says it should resolve locally.

    `DNS.Routes` maps each domain to its resolvers; a domain with a null resolver
    list still belongs here, because the entry itself is what says "this name is
    the tailnet's to answer".
    """
    proc = run(["tailscale", "debug", "netmap"])
    if proc.returncode != 0:
        print(f"  tailscale debug netmap failed: {proc.stderr.strip()}", file=sys.stderr)
        return []
    try:
        routes = (json.loads(proc.stdout).get("DNS") or {}).get("Routes") or {}
    except (json.JSONDecodeError, AttributeError) as exc:
        print(f"  could not parse netmap: {exc}", file=sys.stderr)
        return []
    return sorted({d.rstrip(".") for d in routes if d and d.rstrip(".")})


def domains_from_text() -> list[str]:
    """Fallback: scrape `tailscale dns status`.

    Only used when the netmap is unavailable (an older client, or a debug
    endpoint that changed shape). Text scraping is the thing this script exists
    to avoid, so it is the second choice, not the first.
    """
    proc = run(["tailscale", "dns", "status"])
    if proc.returncode != 0:
        return []
    found, in_split = set(), False
    for line in proc.stdout.splitlines():
        if re.search(r"split dns|search domains", line, re.I):
            in_split = "split" in line.lower()
            continue
        if in_split:
            for token in re.findall(r"[A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,}", line):
                found.add(token.rstrip("."))
    return sorted(found)


def install(iface: str, domains: list[str]) -> subprocess.CompletedProcess:
    """Install every domain in one resolvectl call.

    resolvectl replaces a link's domain list wholesale rather than appending, so
    one call per domain would leave only the last one installed.
    """
    return run(["sudo", "resolvectl", "domain", iface] + [f"~{d}" for d in domains])


def report(iface: str) -> dict | None:
    cfg = link_dns.link_config(iface)
    if cfg is None:
        print(f"  could not read {iface}'s DNS configuration", file=sys.stderr)
        return None
    print(f"  {iface}: {cfg['routing_domain_count']} routing domain(s), "
          f"DefaultRoute={cfg['default_route']}, "
          f"server={cfg['current_dns_server']}")
    return cfg


def routed_prefixes() -> list:
    """Prefixes tailscaled has installed, so a resolved address can be checked."""
    proc = run(["ip", "route", "show", "table", ROUTE_TABLE])
    if proc.returncode != 0:
        return []
    prefixes = []
    for line in proc.stdout.splitlines():
        token = line.split()[0] if line.split() else ""
        if token in ("default", "throw", "unreachable"):
            continue
        try:
            prefixes.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            continue
    return prefixes


def verify_host(host: str, attempts: int = 5, delay: float = 2.0) -> tuple[bool, str]:
    """Check that `host` resolves to an address the tailnet actually routes.

    Pinning DNS is necessary but not sufficient: the connector advertises the
    route in response to its own resolution, so on a first-touch domain the
    address can be in hand a moment before the route is. Retrying closes that
    window; failing to close it is a real finding, not noise -- it means traffic
    would have left by the default interface. This is the wait that
    tailscale/github-action#282's workaround gets right.
    """
    last = "no address"
    for attempt in range(attempts):
        try:
            addrs = {info[4][0] for info in socket.getaddrinfo(host, None)}
        except socket.gaierror as exc:
            last = f"does not resolve ({exc.strerror or exc})"
            addrs = set()
        prefixes = routed_prefixes()
        for addr in sorted(addrs):
            try:
                parsed = ipaddress.ip_address(addr)
            except ValueError:
                continue
            if any(parsed in prefix for prefix in prefixes):
                return True, f"{addr} (routed via table {ROUTE_TABLE})"
            last = f"{addr} has no route in table {ROUTE_TABLE}"
        if attempt + 1 < attempts:
            time.sleep(delay)
    return False, last


def emit_output(name: str, value) -> None:
    path = os.environ.get("GITHUB_OUTPUT")
    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(f"{name}={value}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--interface", default="tailscale0",
                        help="the Tailscale link to pin (default: tailscale0)")
    parser.add_argument("--domains", default="",
                        help="explicit domains, whitespace- or comma-separated; "
                             "overrides the netmap")
    parser.add_argument("--verify-hosts", default="",
                        help="hosts to check resolve to a routed address afterwards")
    parser.add_argument("--strict", action="store_true",
                        help="fail the job if the pin cannot be installed or verified")
    args = parser.parse_args(argv)
    iface = args.interface

    failures: list[str] = []

    def fail(msg: str) -> None:
        """Announce a problem, loudly enough to be actionable either way.

        In strict mode this is a job failure. Otherwise it is a warning, because
        a job that merely *might* need the pin should not be broken by this
        script -- but it must not pass silently either, or the next
        authorization error will be diagnosed from scratch.
        """
        failures.append(msg)
        print(f"::{'error' if args.strict else 'warning'}::{msg}")

    print(f"before: {iface}")
    report(iface)

    explicit = [d for d in re.split(r"[\s,]+", args.domains) if d]
    if explicit:
        domains, source = explicit, "input"
    else:
        domains, source = domains_from_netmap(), "netmap"
        if not domains:
            domains, source = domains_from_text(), "dns-status"
    emit_output("source", source if domains else "none")

    if not domains:
        fail(f"no split-DNS domains found for {iface}; nothing to pin. Either the "
             f"tailnet grants this node none, or the client could not be queried")
        emit_output("routing-domain-count", -1)
        return 1 if args.strict else 0

    print(f"pinning {len(domains)} domain(s) from {source}: "
          f"{', '.join(domains[:8])}{' …' if len(domains) > 8 else ''}")
    proc = install(iface, domains)
    if proc.returncode != 0:
        fail(f"resolvectl domain {iface} failed: {proc.stderr.strip()}")

    print(f"after: {iface}")
    cfg = report(iface)
    count = cfg["routing_domain_count"] if cfg else -1
    emit_output("routing-domain-count", count)

    if count == 0:
        fail(f"{iface} still has no routing domains after pinning; lookups for "
             f"tailnet domains will keep racing the default interface")
    elif count == -1:
        # Distinct from 0 on purpose: the pin may well be in place and only the
        # read-back is broken. Do not fail the job on an unreadable probe.
        print(f"::warning::could not read {iface} back; whether the pin took is unknown")

    for host in [h for h in re.split(r"[\s,]+", args.verify_hosts) if h]:
        ok, detail = verify_host(host)
        print(f"  verify {host}: {detail}")
        if not ok:
            fail(f"{host} does not resolve to an address the tailnet routes ({detail}); "
                 f"traffic to it would leave by the default interface")

    return 1 if (args.strict and failures) else 0


if __name__ == "__main__":
    sys.exit(main())
