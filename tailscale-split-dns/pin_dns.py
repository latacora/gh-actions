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
    """Every command this script runs goes through here; see link_dns.capture."""
    return link_dns.capture(cmd)


def domains_from_netmap() -> list[str]:
    """The split-DNS domains this node's netmap says it should resolve locally.

    `DNS.Routes` maps each domain to its resolvers; a domain with a null resolver
    list still belongs here, because the entry itself is what says "this name is
    the tailnet's to answer".

    `tailscale debug` is root-only unless someone has run `tailscale set
    --operator`, which on an ephemeral runner nobody has: the unprivileged call
    fails with "debug access denied". So retry under sudo, which this script
    already needs for resolvectl, rather than falling through to scraping text --
    the netmap is the authoritative list and the fallback is a regex over output
    written for humans.
    """
    attempts = (["tailscale", "debug", "netmap"],
                ["sudo", "tailscale", "debug", "netmap"])
    errors = []
    for cmd in attempts:
        proc = run(cmd)
        if proc.returncode == 0:
            break
        errors.append(f"  {' '.join(cmd)} failed: {proc.stderr.strip()}")
    else:
        # Only now is it news: a failure that the next attempt recovers from
        # would otherwise read as the cause of whatever happens later.
        print("\n".join(errors), file=sys.stderr)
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


def report(iface: str) -> tuple[set[str] | None, str | None]:
    """Print the link's DNS configuration, and return its routing domains.

    Prefers D-Bus, which also carries DefaultRoute and the resolver in use, and
    falls back to `resolvectl domain` for the domain list alone. `(None, None)`
    means the configuration could not be read at all.
    """
    cfg = link_dns.link_config(iface)
    if cfg is not None:
        print(f"  {iface}: {cfg['routing_domain_count']} routing domain(s), "
              f"DefaultRoute={cfg['default_route']}, "
              f"server={cfg['current_dns_server']}")
        return {link_dns.normalise(d) for d in cfg["routing_domains"]}, "d-bus"
    installed = link_dns.routing_domains_text(iface)
    if installed is not None:
        print(f"  {iface}: {len(installed)} routing domain(s), read via resolvectl "
              f"because D-Bus was unreadable")
        return installed, "resolvectl"
    print(f"  could not read {iface}'s DNS configuration", file=sys.stderr)
    return None, None


def routed_prefixes() -> list:
    """Prefixes tailscaled has installed, so a resolved address can be checked.

    Both families: `ip route` shows only IPv4 unless asked for inet6, and a
    connector that resolved a AAAA record installs an IPv6 route, so checking
    only IPv4 would call a perfectly routed address unrouted.
    """
    prefixes = []
    for family in ("-4", "-6"):
        proc = run(["ip", family, "route", "show", "table", ROUTE_TABLE])
        if proc.returncode != 0:
            continue
        for line in proc.stdout.splitlines():
            token = line.split()[0] if line.split() else ""
            if token in ("default", "throw", "unreachable", "blackhole", "prohibit"):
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
                parsed = ipaddress.ip_address(addr.split("%")[0])  # drop any zone id
            except ValueError:
                continue
            # Compare version explicitly: containment across families is not a
            # meaningful question, and asking it is an error in some Pythons.
            if any(parsed.version == prefix.version and parsed in prefix
                   for prefix in prefixes):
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

    # Before anything else, because on a platform without systemd-resolved every
    # step below is meaningless: there is no link to configure, no routing
    # domains, and nothing to read back. Strict mode treats it as the
    # misconfiguration it is -- asking for a Linux fix on a macOS runner -- and
    # non-strict warns, for a matrix job where only some legs need the pin.
    reason = link_dns.unsupported_reason()
    if reason:
        fail(f"cannot pin split-DNS domains: {reason}")
        emit_output("routing-domain-count", -1)
        emit_output("source", "none")
        return 1 if args.strict else 0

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
    installed, _ = report(iface)
    emit_output("routing-domain-count", -1 if installed is None else len(installed))

    if installed is None:
        # Distinct from "zero domains installed", but still a failure: a pin
        # that cannot be verified is indistinguishable from one that never
        # happened, and passing here is how the original bug goes unnoticed. Two
        # independent read paths have to fail to reach this.
        fail(f"could not read {iface}'s DNS configuration back through either "
             f"D-Bus or resolvectl, so whether the pin took is unknown")
    else:
        # Compare the requested set, not just the count. A nonempty list proves
        # nothing: it may hold domains tailscaled installed for its own reasons,
        # or the subset left behind if the list was rewritten between installing
        # and reading it back.
        missing = sorted({link_dns.normalise(d) for d in domains} - installed)
        if missing:
            shown = ", ".join(missing[:5]) + (" …" if len(missing) > 5 else "")
            fail(f"{len(missing)} of {len(domains)} requested domain(s) are not "
                 f"routing domains on {iface} after pinning ({shown}); lookups "
                 f"for them will keep racing the default interface")

    for host in [h for h in re.split(r"[\s,]+", args.verify_hosts) if h]:
        ok, detail = verify_host(host)
        print(f"  verify {host}: {detail}")
        if not ok:
            fail(f"{host} does not resolve to an address the tailnet routes ({detail}); "
                 f"traffic to it would leave by the default interface")

    return 1 if (args.strict and failures) else 0


if __name__ == "__main__":
    sys.exit(main())
