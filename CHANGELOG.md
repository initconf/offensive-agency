# Changelog

Versions are git tags. Each section is the message of that release's commit in
the public repository.

## v1.2.1

- Tests: the cluster test also runs on Zeek 8.x. Its vendored ZeroMQ helper used a cast that only Zeek 9 parses, so the test failed there; detection was not affected.

## v1.2.0

Fewer false positives, and a simpler way to supply the site config file.

- New option `watch_url_only_ips` (default F). Addresses the feed knows only
  from resolving a listed URL are no longer watched; their domains still are.
  Such addresses can be shared front-ends of large hosting providers, which
  would match ordinary web traffic.
- OAST callback lookups need the per-test label: the 20+ character
  correlation id for interactsh names, the 6-character subdomain for
  dnslog.cn. Lookups of the bare domains or their name servers are no longer
  reported as callbacks.
- Site add-on: a config file saved as `scripts/lbl/lbl.cfg` is registered
  automatically when present (git ignores it). Registering a file kept
  elsewhere from local.zeek works as before.
- Tests: new false-positives test; the cluster test no longer depends on the
  wall clock or on the name of the checkout directory.

## v1.1.0

ThreatDefence source, low-confidence notices, notice policy in the site add-on.

## v1.0.1

Tests are self-contained and portable.
