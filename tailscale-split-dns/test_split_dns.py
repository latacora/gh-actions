#!/usr/bin/env python3
"""Tests for pin_dns.py and link_dns.py.

Everything here runs offline: no tailnet, no systemd-resolved, no sudo. Each test
replaces the one function that shells out (`run`, or `subprocess.run`) with a
recorded transcript, so the parsing, the precedence between read paths, and the
strict/non-strict outcomes are all exercised on a laptop.

The transcripts follow the output seen on a hosted runner. That matters most for
the D-Bus payloads: busctl's variant envelopes have changed shape between systemd
versions, so `dbus_domains` reproduces the nesting rather than a tidied version
of it -- flattening it would test the tidying.

    python3 -m unittest discover -s tailscale-split-dns
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import link_dns  # noqa: E402
import pin_dns  # noqa: E402


def completed(stdout: str = "", stderr: str = "", returncode: int = 0):
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


def fake_run(transcript: dict, default=None):
    """A `run` that answers from a {command-prefix: CompletedProcess} table.

    Keyed on a prefix so a test can match `tailscale debug netmap` without
    restating the whole argv, which for the resolvectl call is 238 domains long.
    """
    def _run(cmd):
        joined = " ".join(cmd)
        for prefix, result in transcript.items():
            if joined.startswith(prefix):
                return result
        if default is not None:
            return default
        raise AssertionError(f"unexpected command: {joined}")
    return _run


NETMAP = json.dumps({"DNS": {"Routes": {
    "example.ts.net.": ["100.100.100.100"],
    "abc.execute-api.us-east-1.amazonaws.com.": None,
    "": ["100.100.100.100"],
}}})

DNS_STATUS = """\
Split DNS Routes:
\texample.ts.net
\tabc.execute-api.us-east-1.amazonaws.com
Search Domains:
\tcorp.example.com
"""


def dbus_domains(pairs, default_route=True, server=(2, [100, 100, 100, 100])):
    """A busctl GetAll payload for resolve1.Link, enveloped the way busctl does.

    Two envelopes, both load-bearing: `a{sv}`'s `data` is the list of the call's
    return values, so the property dictionary is its single element, and each
    property value carries its own variant tag around the value itself.
    """
    return json.dumps({"type": "a{sv}", "data": [{
        "Domains": {"type": "a(sb)",
                    "data": [[name, routing] for name, routing in pairs]},
        "DefaultRoute": {"type": "b", "data": default_route},
        "CurrentDNSServerEx": {"type": "(iayqs)",
                               "data": [server[0], server[1], 53, ""]},
    }]})


class Normalise(unittest.TestCase):
    def test_strips_tilde_dot_and_case(self):
        self.assertEqual(link_dns.normalise("~Example.TS.net."), "example.ts.net")

    def test_leaves_a_plain_domain_alone(self):
        self.assertEqual(link_dns.normalise("example.ts.net"), "example.ts.net")


class RoutingDomainsText(unittest.TestCase):
    def test_keeps_routing_domains_and_drops_search_domains(self):
        out = "Link 5 (tailscale0): ~example.ts.net corp.example.com ~Other.Net."
        with mock.patch.object(link_dns.subprocess, "run",
                               return_value=completed(out)):
            self.assertEqual(link_dns.routing_domains_text("tailscale0"),
                             {"example.ts.net", "other.net"})

    def test_wrapped_output_is_not_truncated(self):
        # `resolvectl status` wraps; `resolvectl domain` should not, but parsing
        # everything after the colon means it does not matter either way. This is
        # the bug that once reported 238 domains as 1.
        out = "Link 5 (tailscale0): ~a.net\n  ~b.net ~c.net\n"
        with mock.patch.object(link_dns.subprocess, "run",
                               return_value=completed(out)):
            self.assertEqual(link_dns.routing_domains_text("tailscale0"),
                             {"a.net", "b.net", "c.net"})

    def test_no_domains_is_an_empty_set_not_none(self):
        with mock.patch.object(link_dns.subprocess, "run",
                               return_value=completed("Link 5 (tailscale0):\n")):
            self.assertEqual(link_dns.routing_domains_text("tailscale0"), set())

    def test_command_failure_is_none(self):
        with mock.patch.object(link_dns.subprocess, "run",
                               return_value=completed(returncode=1)):
            self.assertIsNone(link_dns.routing_domains_text("tailscale0"))


class LinkConfig(unittest.TestCase):
    def test_splits_routing_from_search_domains(self):
        payload = dbus_domains([("example.ts.net", True), ("corp.example.com", False)])
        with mock.patch.object(link_dns, "ifindex", return_value=5), \
             mock.patch.object(link_dns, "link_path", return_value="/x"), \
             mock.patch.object(link_dns.subprocess, "run",
                               return_value=completed(payload)):
            cfg = link_dns.link_config("tailscale0")
        self.assertEqual(cfg["routing_domains"], ["example.ts.net"])
        self.assertEqual(cfg["search_domains"], ["corp.example.com"])
        self.assertEqual(cfg["routing_domain_count"], 1)
        self.assertTrue(cfg["default_route"])
        self.assertEqual(cfg["current_dns_server"], "100.100.100.100")

    def test_one_routing_domain_is_not_collapsed_into_its_fields(self):
        # The regression _unwrap guards against: a one-element Domains list must
        # not become the (name, routing-only) struct itself, which would read as
        # two entries and report zero routing domains.
        payload = dbus_domains([("example.ts.net", True)])
        with mock.patch.object(link_dns, "ifindex", return_value=5), \
             mock.patch.object(link_dns, "link_path", return_value="/x"), \
             mock.patch.object(link_dns.subprocess, "run",
                               return_value=completed(payload)):
            cfg = link_dns.link_config("tailscale0")
        self.assertEqual(cfg["routing_domain_count"], 1)

    def test_unknown_interface_is_none(self):
        with mock.patch.object(link_dns, "ifindex", return_value=None):
            self.assertIsNone(link_dns.link_config("nope0"))

    def test_busctl_failure_is_none(self):
        with mock.patch.object(link_dns, "ifindex", return_value=5), \
             mock.patch.object(link_dns, "link_path", return_value="/x"), \
             mock.patch.object(link_dns.subprocess, "run",
                               return_value=completed(stderr="boom", returncode=1)):
            self.assertIsNone(link_dns.link_config("tailscale0"))


class EscapedPath(unittest.TestCase):
    def test_leading_digit_is_hex_escaped(self):
        # `_2` is the natural guess and resolved rejects it as Unknown object.
        self.assertEqual(link_dns._escaped_path(2),
                         "/org/freedesktop/resolve1/link/_32")

    def test_later_digits_are_left_alone(self):
        self.assertEqual(link_dns._escaped_path(12),
                         "/org/freedesktop/resolve1/link/_312")


class RoutingDomainsPrecedence(unittest.TestCase):
    def test_dbus_wins(self):
        with mock.patch.object(link_dns, "link_config",
                               return_value={"routing_domains": ["A.net."]}), \
             mock.patch.object(link_dns, "routing_domains_text",
                               return_value={"never.used"}):
            self.assertEqual(link_dns.routing_domains("tailscale0"),
                             ({"a.net"}, "d-bus"))

    def test_falls_back_to_resolvectl(self):
        with mock.patch.object(link_dns, "link_config", return_value=None), \
             mock.patch.object(link_dns, "routing_domains_text",
                               return_value={"a.net"}):
            self.assertEqual(link_dns.routing_domains("tailscale0"),
                             ({"a.net"}, "resolvectl"))

    def test_both_unreadable_is_none(self):
        with mock.patch.object(link_dns, "link_config", return_value=None), \
             mock.patch.object(link_dns, "routing_domains_text", return_value=None):
            self.assertEqual(link_dns.routing_domains("tailscale0"), (None, None))


class DomainsFromNetmap(unittest.TestCase):
    def test_strips_trailing_dots_and_empty_keys(self):
        with mock.patch.object(pin_dns, "run",
                               fake_run({"tailscale debug netmap": completed(NETMAP)})):
            self.assertEqual(pin_dns.domains_from_netmap(),
                             ["abc.execute-api.us-east-1.amazonaws.com",
                              "example.ts.net"])

    def test_retries_under_sudo_when_debug_access_is_denied(self):
        # `tailscale debug` is root-only unless someone ran `tailscale set
        # --operator`, which on a hosted runner nobody has. Observed in
        # latacora/junco-config CI: the unprivileged call fails and the netmap,
        # the authoritative source, would otherwise never be used at all.
        denied = completed(stderr="Access denied: debug access denied", returncode=1)
        calls = []

        def _run(cmd):
            calls.append(cmd)
            return completed(NETMAP) if cmd[0] == "sudo" else denied

        with mock.patch.object(pin_dns, "run", _run):
            self.assertEqual(len(pin_dns.domains_from_netmap()), 2)
        self.assertEqual([c[0] for c in calls], ["tailscale", "sudo"])

    def test_both_attempts_failing_is_empty(self):
        denied = completed(stderr="Access denied", returncode=1)
        with mock.patch.object(pin_dns, "run", lambda cmd: denied):
            self.assertEqual(pin_dns.domains_from_netmap(), [])

    def test_unparseable_netmap_is_empty(self):
        with mock.patch.object(pin_dns, "run",
                               fake_run({"tailscale": completed("not json")})):
            self.assertEqual(pin_dns.domains_from_netmap(), [])


class DomainsFromText(unittest.TestCase):
    def test_scrapes_the_split_dns_section_only(self):
        with mock.patch.object(pin_dns, "run",
                               fake_run({"tailscale dns status":
                                         completed(DNS_STATUS)})):
            self.assertEqual(pin_dns.domains_from_text(),
                             ["abc.execute-api.us-east-1.amazonaws.com",
                              "example.ts.net"])

    def test_command_failure_is_empty(self):
        with mock.patch.object(pin_dns, "run",
                               fake_run({"tailscale": completed(returncode=1)})):
            self.assertEqual(pin_dns.domains_from_text(), [])


class Install(unittest.TestCase):
    def test_one_call_with_tilde_prefixes(self):
        # resolvectl replaces a link's domain list wholesale, so one call per
        # domain would leave only the last one installed.
        seen = []

        def _run(cmd):
            seen.append(cmd)
            return completed()

        with mock.patch.object(pin_dns, "run", _run):
            pin_dns.install("tailscale0", ["a.net", "b.net"])
        self.assertEqual(seen, [["sudo", "resolvectl", "domain", "tailscale0",
                                 "~a.net", "~b.net"]])


ROUTES_V4 = """\
100.64.0.0/10 dev tailscale0
default throw
throw 10.0.0.0/8
203.0.113.0/24 dev tailscale0
"""
ROUTES_V6 = "2001:db8::/32 dev tailscale0\nblackhole fd00::/8\n"


class RoutedPrefixes(unittest.TestCase):
    def test_reads_both_families_and_drops_control_routes(self):
        with mock.patch.object(pin_dns, "run", fake_run({
                "ip -4": completed(ROUTES_V4), "ip -6": completed(ROUTES_V6)})):
            prefixes = [str(p) for p in pin_dns.routed_prefixes()]
        self.assertEqual(prefixes, ["100.64.0.0/10", "203.0.113.0/24",
                                    "2001:db8::/32"])

    def test_a_failing_family_does_not_lose_the_other(self):
        with mock.patch.object(pin_dns, "run", fake_run({
                "ip -4": completed(returncode=2),
                "ip -6": completed(ROUTES_V6)})):
            self.assertEqual([str(p) for p in pin_dns.routed_prefixes()],
                             ["2001:db8::/32"])


class VerifyHost(unittest.TestCase):
    def _resolve(self, addrs):
        return [(0, 0, 0, "", (addr, 0)) for addr in addrs]

    def test_routed_ipv4(self):
        with mock.patch.object(pin_dns.socket, "getaddrinfo",
                               return_value=self._resolve(["203.0.113.7"])), \
             mock.patch.object(pin_dns, "run", fake_run({
                 "ip -4": completed(ROUTES_V4), "ip -6": completed(ROUTES_V6)})):
            ok, detail = pin_dns.verify_host("api.example.com", attempts=1)
        self.assertTrue(ok, detail)

    def test_routed_ipv6_only_host(self):
        # The IPv4-only `ip route show` this replaced called these unrouted, and
        # would have failed the job on a host that was fine.
        with mock.patch.object(pin_dns.socket, "getaddrinfo",
                               return_value=self._resolve(["2001:db8::1"])), \
             mock.patch.object(pin_dns, "run", fake_run({
                 "ip -4": completed(ROUTES_V4), "ip -6": completed(ROUTES_V6)})):
            ok, detail = pin_dns.verify_host("api.example.com", attempts=1)
        self.assertTrue(ok, detail)

    def test_zone_id_is_stripped(self):
        with mock.patch.object(pin_dns.socket, "getaddrinfo",
                               return_value=self._resolve(["2001:db8::1%eth0"])), \
             mock.patch.object(pin_dns, "run", fake_run({
                 "ip -4": completed(ROUTES_V4), "ip -6": completed(ROUTES_V6)})):
            ok, _ = pin_dns.verify_host("api.example.com", attempts=1)
        self.assertTrue(ok)

    def test_unrouted_public_address(self):
        # The actual failure mode: a public CloudFront address the connector
        # never resolved, so there is no route and the request leaves by eth0.
        with mock.patch.object(pin_dns.socket, "getaddrinfo",
                               return_value=self._resolve(["18.65.1.1"])), \
             mock.patch.object(pin_dns, "run", fake_run({
                 "ip -4": completed(ROUTES_V4), "ip -6": completed(ROUTES_V6)})):
            ok, detail = pin_dns.verify_host("api.example.com", attempts=1)
        self.assertFalse(ok)
        self.assertIn("no route", detail)

    def test_unresolvable_host(self):
        with mock.patch.object(pin_dns.socket, "getaddrinfo",
                               side_effect=pin_dns.socket.gaierror(-2, "Name or service not known")), \
             mock.patch.object(pin_dns, "run", fake_run({}, default=completed())):
            ok, detail = pin_dns.verify_host("nope.example.com", attempts=1)
        self.assertFalse(ok)
        self.assertIn("does not resolve", detail)


class EmitOutput(unittest.TestCase):
    def test_appends_key_equals_value(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "out")
            with mock.patch.dict(os.environ, {"GITHUB_OUTPUT": path}):
                pin_dns.emit_output("routing-domain-count", 238)
                pin_dns.emit_output("source", "netmap")
            with open(path, encoding="utf-8") as handle:
                self.assertEqual(handle.read(),
                                 "routing-domain-count=238\nsource=netmap\n")

    def test_no_github_output_is_not_an_error(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            pin_dns.emit_output("source", "netmap")  # must not raise


class Capture(unittest.TestCase):
    def test_missing_command_is_a_failed_run_not_a_traceback(self):
        proc = link_dns.capture(["tailscale-split-dns-no-such-command"])
        self.assertEqual(proc.returncode, 127)
        self.assertIn("no-such-command", proc.stderr)

    def test_a_real_command_still_works(self):
        self.assertEqual(link_dns.capture(["echo", "hi"]).stdout.strip(), "hi")


class UnsupportedReason(unittest.TestCase):
    def test_non_linux_is_unsupported(self):
        with mock.patch.object(link_dns.platform, "system", return_value="Darwin"):
            self.assertIn("Darwin", link_dns.unsupported_reason())

    def test_linux_without_resolvectl_is_unsupported(self):
        with mock.patch.object(link_dns.platform, "system", return_value="Linux"), \
             mock.patch.object(link_dns.shutil, "which", return_value=None):
            self.assertIn("resolvectl", link_dns.unsupported_reason())

    def test_linux_with_resolvectl_is_supported(self):
        with mock.patch.object(link_dns.platform, "system", return_value="Linux"), \
             mock.patch.object(link_dns.shutil, "which",
                               return_value="/usr/bin/resolvectl"):
            self.assertIsNone(link_dns.unsupported_reason())


class UnsupportedPlatform(unittest.TestCase):
    """Running on macOS or Windows: abort up front, do not touch anything."""

    def setUp(self):
        for patcher in (mock.patch.dict(os.environ, {}, clear=True),
                        mock.patch.object(link_dns, "unsupported_reason",
                                          return_value="the runner is Darwin"),
                        mock.patch.object(pin_dns, "run", self._forbidden)):
            patcher.start()
            self.addCleanup(patcher.stop)

    @staticmethod
    def _forbidden(cmd):
        raise AssertionError(f"nothing should have run, but {cmd} did")

    def test_fails_strict(self):
        self.assertEqual(pin_dns.main(["--strict"]), 1)

    def test_only_warns_without_strict(self):
        self.assertEqual(pin_dns.main([]), 0)

    def test_reports_the_count_as_unreadable_not_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "out")
            os.environ["GITHUB_OUTPUT"] = path
            pin_dns.main([])
            with open(path, encoding="utf-8") as handle:
                self.assertEqual(handle.read(),
                                 "routing-domain-count=-1\nsource=none\n")


class Main(unittest.TestCase):
    """The outcomes a caller sees: exit status, and what got installed."""

    def setUp(self):
        # The platform gate would abort every one of these before it started,
        # since the tests themselves usually run on a developer's macOS laptop.
        for patcher in (mock.patch.dict(os.environ, {}, clear=True),
                        mock.patch.object(link_dns, "unsupported_reason",
                                          return_value=None)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_pins_netmap_domains_and_succeeds(self):
        installed = []

        def _run(cmd):
            if cmd[:2] == ["sudo", "resolvectl"]:
                installed.extend(cmd[4:])
                return completed()
            if cmd[:3] == ["tailscale", "debug", "netmap"]:
                return completed(NETMAP)
            return completed()

        with mock.patch.object(pin_dns, "run", _run), \
             mock.patch.object(link_dns, "link_config", return_value={
                 "routing_domain_count": 2, "default_route": True,
                 "current_dns_server": "100.100.100.100",
                 "routing_domains": ["example.ts.net",
                                     "abc.execute-api.us-east-1.amazonaws.com"]}):
            self.assertEqual(pin_dns.main(["--strict"]), 0)
        self.assertEqual(installed, ["~abc.execute-api.us-east-1.amazonaws.com",
                                     "~example.ts.net"])

    def test_explicit_domains_skip_the_netmap(self):
        def _run(cmd):
            if cmd[:2] == ["sudo", "resolvectl"]:
                return completed()
            raise AssertionError(f"should not have run {cmd}")

        with mock.patch.object(pin_dns, "run", _run), \
             mock.patch.object(link_dns, "link_config", return_value={
                 "routing_domain_count": 1, "default_route": True,
                 "current_dns_server": "100.100.100.100",
                 "routing_domains": ["only.example"]}):
            self.assertEqual(pin_dns.main(["--strict", "--domains", "only.example"]), 0)

    def test_missing_domain_fails_strict(self):
        # The count-based read-back this replaced passed here: one domain was
        # installed, just not the one that was asked for.
        with mock.patch.object(pin_dns, "run", fake_run(
                {"tailscale debug netmap": completed(NETMAP)},
                default=completed())), \
             mock.patch.object(link_dns, "link_config", return_value={
                 "routing_domain_count": 1, "default_route": True,
                 "current_dns_server": "100.100.100.100",
                 "routing_domains": ["example.ts.net"]}):
            self.assertEqual(pin_dns.main(["--strict"]), 1)

    def test_unverifiable_pin_fails_strict(self):
        with mock.patch.object(pin_dns, "run", fake_run(
                {"tailscale debug netmap": completed(NETMAP)},
                default=completed())), \
             mock.patch.object(link_dns, "link_config", return_value=None), \
             mock.patch.object(link_dns, "routing_domains_text", return_value=None):
            self.assertEqual(pin_dns.main(["--strict"]), 1)

    def test_unverifiable_pin_only_warns_without_strict(self):
        with mock.patch.object(pin_dns, "run", fake_run(
                {"tailscale debug netmap": completed(NETMAP)},
                default=completed())), \
             mock.patch.object(link_dns, "link_config", return_value=None), \
             mock.patch.object(link_dns, "routing_domains_text", return_value=None):
            self.assertEqual(pin_dns.main([]), 0)

    def test_no_domains_at_all_fails_strict(self):
        with mock.patch.object(pin_dns, "run",
                               lambda cmd: completed(returncode=1)), \
             mock.patch.object(link_dns, "link_config", return_value=None), \
             mock.patch.object(link_dns, "routing_domains_text", return_value=set()):
            self.assertEqual(pin_dns.main(["--strict"]), 1)

    def test_resolvectl_failure_fails_strict(self):
        def _run(cmd):
            if cmd[:2] == ["sudo", "resolvectl"]:
                return completed(stderr="Failed to set domains", returncode=1)
            if cmd[:3] == ["tailscale", "debug", "netmap"]:
                return completed(NETMAP)
            return completed()

        with mock.patch.object(pin_dns, "run", _run), \
             mock.patch.object(link_dns, "link_config", return_value={
                 "routing_domain_count": 0, "default_route": True,
                 "current_dns_server": "100.100.100.100",
                 "routing_domains": []}):
            self.assertEqual(pin_dns.main(["--strict"]), 1)

    def test_falls_back_to_dns_status_and_records_the_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "out")
            os.environ["GITHUB_OUTPUT"] = path
            with mock.patch.object(pin_dns, "run", fake_run({
                    "tailscale debug netmap": completed(returncode=1),
                    "sudo tailscale debug netmap": completed(returncode=1),
                    "tailscale dns status": completed(DNS_STATUS)},
                    default=completed())), \
                 mock.patch.object(link_dns, "link_config", return_value={
                     "routing_domain_count": 2, "default_route": True,
                     "current_dns_server": "100.100.100.100",
                     "routing_domains": [
                         "example.ts.net",
                         "abc.execute-api.us-east-1.amazonaws.com"]}):
                self.assertEqual(pin_dns.main(["--strict"]), 0)
            with open(path, encoding="utf-8") as handle:
                self.assertIn("source=dns-status", handle.read())


if __name__ == "__main__":
    unittest.main()
