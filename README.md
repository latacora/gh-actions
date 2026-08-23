# gh-actions
Reusable Actions and Workflows for GitHub Actions

## Actions

- [`tailscale-split-dns`](tailscale-split-dns/) — routes a tailnet’s split-DNS domains through the
  Tailscale interface, so App Connector and other internal names resolve via MagicDNS instead of
  racing the runner’s default resolver. Works around
  [tailscale/github-action#282](https://github.com/tailscale/github-action/issues/282).

## Reusable workflows

- [`checkov`](.github/workflows/checkov.yml) — runs Checkov over a directory, annotates the run from
  SARIF, and posts a table of soft failures to the PR.
- [`version`](.github/workflows/version.yml) — computes a date-, branch- and hash-derived version
  identifier, flagging an unclean worktree.

Pin by commit SHA, the way this repo pins its own dependencies:

```yaml
uses: latacora/gh-actions/tailscale-split-dns@<sha>
```
