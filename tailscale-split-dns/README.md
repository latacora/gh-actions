# `tailscale-split-dns`

Routes a tailnet's split-DNS domains through the Tailscale interface, so App
Connector and other internal names resolve via MagicDNS instead of racing the
runner's default resolver.

Use it immediately after `tailscale/github-action`, and immediately before the
steps that talk to the private thing.

```yaml
- name: Tailscale
  uses: tailscale/github-action@306e68a486fd2350f2bfc3b19fcd143891a4a2d8 # v4.1.2
  with:
    oauth-client-id: ${{ secrets.TS_OAUTH_CLIENT_ID }}
    oauth-secret: ${{ secrets.TS_OAUTH_SECRET }}
    tags: tag:ci

- name: Route tailnet lookups through Tailscale
  uses: latacora/gh-actions/tailscale-split-dns@<sha>

- run: ./talk-to-the-private-api
```

## The problem

An App Connector only routes what it resolved. It answers a DNS query for a
domain it serves, then advertises a route for the address it handed back. A
client that resolves the same name somewhere else gets a public address the
connector never resolved, so no route exists for it, the request leaves by the
default interface, and the service on the other end — typically one that
authorizes by source address — rejects it.

On Linux with `systemd-resolved`, `tailscaled` installs the tailnet's DNS
servers on its own link but does not always install the tailnet's split-DNS
domains as **routing** domains. That distinction is the entire bug:
`systemd-resolved` pins a lookup to a single link only when a routing domain
matches the name. With none installed, the Tailscale link and the default
interface are co-equal default scopes and every lookup races — and the local
cloud resolver, a millisecond away, usually beats MagicDNS, which has to reach
the connector's peerapi.

Hence the symptom that makes this expensive to diagnose: **it works, until it
doesn't, on the same commit.** In one measured run, two unpinned legs sent 24
and 22 of 106 lookups out the wrong interface while the pinned leg sent 0.

### Does this describe your failure?

The fingerprint is a tailnet-only name answered `NXDOMAIN` — or resolved to a
public address — by a resolver that is not MagicDNS, intermittently:

```
dial tcp: lookup registry.example.ts.net on 168.63.129.16:53: no such host
```

`168.63.129.16` is Azure's resolver, which is what hosted runners use;
`127.0.0.53` is the `systemd-resolved` stub, which answers `NXDOMAIN` when the
scope it picked doesn't know the name. A telling variant is one tool working
while another fails in the same job — the race has a winner per lookup.

Run `link_dns.py` to tell that apart from the other bugs that share the symptom
(see [Limitations](#limitations)):

```yaml
- run: python3 link_dns.py    # every link's typed resolve1 config, as JSON
```

`link_dns.py --domains tailscale0` prints just that link's routing domains, and
`--count` prints how many, or `-1` if neither read path worked.

`routing_domain_count: 0` with `default_route: true` on both links is this bug.
Routing domains present and lookups still failing is *not* — look at packet
filtering instead.

## Inputs

| input | default | meaning |
|---|---|---|
| `mode` | `pin` | `pin` installs the routing domains; `check` only reports the count |
| `interface` | `tailscale0` | the Tailscale link to configure |
| `domains` | *(netmap)* | explicit domains, whitespace- or comma-separated |
| `verify-hosts` | — | hosts to check resolve to a routed address after pinning |
| `strict` | `true` | fail the job if the pin cannot be installed or verified |

With `domains` empty, the list comes from `tailscale debug netmap`'s
`DNS.Routes`: the authoritative record of what the tailnet's ACLs grant this
node, so it stays correct as domains are added. `tailscale debug` is root-only
unless someone has run `tailscale set --operator`, which on an ephemeral runner
nobody has, so the call is retried under `sudo`. Only if both fail does it fall
back to scraping `tailscale dns status`.

`verify-hosts` closes a second gap: pinning DNS is necessary but not sufficient,
because the connector advertises the route in response to its own resolution, so
on a first-touch domain the address can arrive a moment before the route. Each
host is resolved and checked against `ip route show table 52` in both address
families, with retries.

`mode` and the platform are validated unconditionally, because every other step
is conditional on them — a typo, or a macOS runner, would otherwise skip
everything and report success.

Keep `strict: true`. Failing at this step is far cheaper than debugging an
authorization error or a timeout twenty minutes into a job, and a silent no-op
is indistinguishable from the bug this exists to fix. In `strict` mode the step
fails if any requested domain is missing from the link afterwards, if the
configuration cannot be read back at all, or if a `verify-hosts` entry resolves
to an unrouted address.

The read-back compares the **set** of requested domains against what the link
reports, not just the count: a nonempty list proves nothing, since it may hold
domains `tailscaled` installed for its own reasons, or the subset left behind if
something rewrote the list in between. It is read from
`org.freedesktop.resolve1.Link` over D-Bus, falling back to `resolvectl domain
<interface>`; only if both fail is the pin treated as unverifiable.

## Outputs

| output | meaning |
|---|---|
| `routing-domain-count` | routing domains on the interface afterwards; `-1` means unreadable, deliberately distinct from `0` |
| `source` | `input`, `netmap`, `dns-status`, or `none` |

## Checking it survived

`tailscaled` rewrites resolver configuration on every netmap update, so a long
job can have its pin wiped mid-flight. A `check` step after the work says
whether that happened, which is the difference between "the fix regressed" and
"the fix is wrong":

```yaml
- name: Did the split-DNS pin survive?
  if: always()
  uses: latacora/gh-actions/tailscale-split-dns@<sha>
  with:
    mode: check
```

It only ever warns. For the same reason, pin as late as possible: the shorter
the window between pinning and using it, the less chance of losing it.

## Requirements

`systemd-resolved` as the runner's resolver, plus `busctl`, `python3` and
passwordless `sudo` — all present on GitHub-hosted Ubuntu runners. No Python
packages. The scripts are standalone and can be vendored if you'd rather not
depend on this repository.

The platform is checked before anything else runs, since routing domains are a
`systemd-resolved` concept and a macOS or Windows runner has no equivalent to
configure. On a runner that is not Linux, or is Linux without `resolvectl`, the
action says which and stops:

- `mode: pin` with `strict: true` (the default) **fails**. Asking for a
  Linux-only fix on a runner that cannot have the problem is a misconfiguration,
  and doing nothing quietly is how the bug this exists to fix goes unnoticed.
- `mode: pin` with `strict: false` warns and skips, for a matrix where only some
  legs need the pin.
- `mode: check` warns and skips, since it never fails a job.

In every skipped case `routing-domain-count` is `-1`, not `0`.

## Tests

```sh
python3 -m unittest discover -s tailscale-split-dns
```

Offline: every command that shells out is stubbed, so the parsing, the precedence
between the two read paths, and the strict/non-strict outcomes are all exercised
without a tailnet.

## Limitations

- **Containers don't use the host's resolver.** `docker build`, buildx and
  container-based actions have their own DNS, so pinning the host changes
  nothing for them. Those need `driver-opts: network=host`, buildkitd
  `[dns] nameservers`, or `{"dns": ["100.100.100.100"]}` in
  `/etc/docker/daemon.json`. See upstream #101 and #108.
- **Not a fix for packet-filter bugs.** Queries that reach MagicDNS and get
  dropped produce the same `NXDOMAIN` and are unaffected by this. See
  `TS_DEBUG_FIREWALL_MODE` in upstream #173 and tailscale/tailscale#13863.
- **Non-`systemd-resolved` hosts are out of scope**, including macOS and Windows
  runners, containers, Alpine, and distributions using plain `resolv.conf`.
  Detected and refused up front rather than attempted; see
  [Requirements](#requirements).
- **Only routes what the netmap advertises.** A domain missing from the tailnet's
  ACLs won't be pinned, correctly — pass `domains` if you need to override that.

## Why not `resolvectl domain tailscale0 '~.'`

Because it routes *all* DNS through MagicDNS, including `github.com`, the OIDC
endpoint and the cloud provider's own APIs. Upstream rejects it for the same
reason. The point is to move as little as possible.

## Upstream

This implements what [tailscale/github-action#282][282] asks Tailscale to do:
read the App Connector domains from the netmap and route only those through the
Tailscale link. Delete this action once `tailscaled` does it itself.

Reports sharing the fingerprint, some closed on a reachability theory that
cannot address a resolver-scope race: [#101][], [#107][], [#108][], [#129][],
[#130][], [#173][], [#282][].

[282]: https://github.com/tailscale/github-action/issues/282
[#101]: https://github.com/tailscale/github-action/issues/101
[#107]: https://github.com/tailscale/github-action/issues/107
[#108]: https://github.com/tailscale/github-action/issues/108
[#129]: https://github.com/tailscale/github-action/issues/129
[#130]: https://github.com/tailscale/github-action/issues/130
[#173]: https://github.com/tailscale/github-action/issues/173
[#282]: https://github.com/tailscale/github-action/issues/282
