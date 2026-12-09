=================================================================================
offensive-agency: detect offensive AI agents on your network
=================================================================================

`offensive.agency <https://www.offensive.agency/>`_ tracks Internet-exposed
consoles of offensive AI agents (ARTEX, CyberStrikeAI, PentAGI, HexStrike AI,
RedAmon, Strix, Cairn, BugTraceAI, ...). Data by `ONYPHE <https://www.onyphe.io/>`_,
free, no API key. This package turns that feed into precise, cluster-safe Zeek
notices.

Following functionality is provided by the package
--------------------------------------------------
::

        1) Feed sync: the manager polls the feed every 30 min with conditional
           (ETag) requests, filters it for precision, and keeps the Intel
           framework in sync (inserts new indicators, removes ones that left
           the feed). Workers match at line rate.
        2) IP and domain matching, direction-aware: established TCP to/from a
           listed host; DNS queries, TLS SNI and HTTP Host for listed domains.
        3) Behavioural signatures from each agent's documented traces:
           User-Agents, C2 implant headers, web-shell managers, payload
           markers, update/telemetry endpoints, OAST callback lookups.
        4) Your own address in the feed: Local_Host_Listed.
        5) Feed health: Feed_Problem on repeated fetch failures or stale data.
        6) Optional second source: ThreatDefence's report-sourced IoCs (actor
           C2, payload, skimmer and attack-source hosts that a console feed
           cannot see), same notices, same dedup. See *ThreatDefence source*.

Installation
------------
::

        zkg install offensive-agency
        # or, from a checkout, in local.zeek:
        @load /path/to/offensive-agency/scripts

Requirements: Zeek >= 8.0, ``curl`` >= 7.68 on the manager (for ETag support),
outbound HTTPS from the manager to www.offensive.agency (or see *Air-gapped
sensors* below). Set ``Site::local_nets``: every decision depends on direction.

Configuration (Config framework, no redef)
------------------------------------------

All tunables are ``option`` values. Copy ``scripts/offensive-agency.cfg.example``,
uncomment what you need, and register it::

        redef Config::config_files += { "/etc/zeek/offensive-agency.cfg" };

Changes take effect without restarting Zeek; in a cluster the manager reads
the file and pushes values to all nodes. Filtering options re-apply the cached
feed immediately. Most useful knobs:

=================================  ==========  ===========================================
option                             default     purpose
=================================  ==========  ===========================================
``min_level``                      confirmed   ``probable`` = one fingerprint family is enough
``include_cdn_ips``                F           CDN fronts serve thousands of unrelated sites
``watch_url_only_ips``             F           IPs known only from resolving a listed URL
                                               (often shared Google/Vercel fronts mislabelled
                                               cloud/hosting); their domains are still watched
``max_ip_age``                     7 days      last seen within N of the feed's newest day
``max_cloud_ip_age``               3 days      cloud IPs get reassigned quickly
``ignore_hosts``                   {}          your scanners / pentest boxes / researchers
``ignore_indicators``              {}          feed IPs or domains never to watch
``inbound_ignore_ports``           {}          inbound contacts logged but not noticed
``disabled_signatures``            {}          behavioural signature ids to turn off
``dedup_interval``                 1 day       one log row + notice per finding per window
``refresh_interval``               30 min      feed poll period (304 when nothing changed)
``feed_file``                      ""          read a local NDJSON copy instead of HTTP
``fetch_proxy``                    ""          HTTP(S)/SOCKS proxy for the fetch (curl -x)
``td_file``                        ""          ThreatDefence TSV (fetch-threatdefence.sh)
``td_min_confidence``              medium      ThreatDefence rows at or above this
``td_ignore_indicators``           (services)  ThreatDefence values never to watch
``td_skip_context``                vpn, proxy  skip rows whose context says shared
=================================  ==========  ===========================================

Notices
-------

================================  ============================================================  ===========
Notice                            Meaning                                                        dedup key
================================  ============================================================  ===========
Outbound_To_Agent_Host            local host connected to a listed agent host (msg says when     local+remote
                                  it was the agent's console port, and co-hosted C2)
Inbound_From_Agent_Host           listed host completed a TCP connection to you (or appeared     remote
                                  in X-Forwarded-For)
Agent_Domain_Contact              local client resolved / SNI / Host of a listed agent domain    local+domain
Agent_Activity_Inbound            inbound HTTP carries an agent signature                         agent+remote
Agent_Running_Locally             a local host emits an agent's signature or calls its update     agent+local
                                  / telemetry endpoints: someone runs an agent inside
Agent_Implant_Or_Webshell         built-in C2 beacon (X-Implant-Token) or agent web-shell         agent+hosts
                                  manager: treat as a full intrusion
OAST_Callback_Lookup              local host resolved a dnslog.cn / interactsh callback name      service+local
                                  (the per-test label, not the bare domain or its
                                  nameservers): a blind injection probably landed
Local_Host_Listed                 one of YOUR addresses runs an exposed agent console             address
Feed_Problem                      fetch failures, empty/shrunk feed, stale data                   problem
Agent_Low_Confidence              everything else: weak signatures, transit, ignored inbound       per finding
                                  ports. For context; site policy should only log it
================================  ============================================================  ===========

``$src`` is the address to act on: the remote end for inbound findings, the
local host otherwise. ``$sub`` carries the feed context (network type, ASN,
country, co-hosted C2 such as Sliver, first/last seen, link to the host page).

Example::

        OffensiveAgency::Outbound_To_Agent_Host  10.1.1.5 connected to 45.33.1.10:8787/tcp on
          its agent console port, a host running an exposed offensive AI agent (artex:confirmed)
          sub: net=hosting AS64500 NL Example Hosting co-hosted C2=Sliver seen=2026-11-10..2026-11-24
               https://www.offensive.agency/host/45.33.1.10

Every finding is raised as a notice (one place to look, like scan-NG), and
the site's ``Notice::policy`` decides email/drop. Every finding is also in
``offensive_agency.log`` (kind, indicator,
direction, local/remote host, agents, role, context, note). Intel matches also
appear in the standard ``intel.log`` with source ``offensive.agency``.

How false positives are kept down
---------------------------------
::

        - Only "confirmed" detections (two independent fingerprint families).
        - Shared CDN fronts are never watched by IP (their domains still are).
        - Cloud addresses age out after 3 days; everything after the 7-day
          active window. Ages are measured against the feed's newest day.
        - IPs match on ESTABLISHED TCP only: SYN scans and backscatter from
          listed hosts never fire.
        - Transit traffic (neither end local) is only Agent_Low_Confidence.
        - Behavioural signatures were curated from the agents' traces: generic
          traits (stock nuclei/sqlmap UAs, python-requests bursts, PentAGI's
          28000-29999 return ports) were left out. Borderline ones (the
          truncated "...AppleWebKit/537.36" UA, the public PHP-PoC boundary)
          are marked weak: only Agent_Low_Confidence. A weak trait is
          upgraded only when paired with its implant's own request (the
          truncated UA or a 64-hex X-Session-Token on CyberStrikeAI's
          POST /check_in or GET /tasks?session_id=).
        - One notice per logical finding per day, decided on a single node.
        - Your own listed hosts are reported, never inserted as indicators.
        - A feed that shrinks by more than half is applied additively only.
        - Removals use purge_indicator=F: the same IP from another intel
          source (MISP, ...) is untouched.

Replay check: ordinary traffic without agent activity should produce no
findings with the live feed; replay a capture of your own to confirm.

Cluster design
--------------
::

        manager:  fetch (Exec+curl, ETag) -> parse (from_json) -> filter
                  -> Intel::insert / Intel::remove ---------------------+
                                                                        |  Intel framework
        workers:  min_data_store match (conn/DNS/SNI/Host) <------------+  distribution
                  behavioural signatures (http_header, dns_request, SNI)
                     |                     |
                     | Intel::match_remote | OffensiveAgency::hit (pre-filtered per worker)
                     v                     v
        manager:  decide + dedup + Log::write + NOTICE   (exactly once)

All decisions happen on the manager: Intel::match is delivered there anyway,
the feed metadata used for enrichment lives there, and hit volume is bounded by
the feed and signature set rather than by traffic. Standalone (``zeek -r``)
runs the same code in one process.

The manager caches the feed and its ETag in ``state_dir``; after a restart it
loads the cached copy immediately (works even if the API is down), then does a
conditional refresh.

Proxies and air-gapped sensors
------------------------------
Behind a proxy, either set ``OffensiveAgency::fetch_proxy``
(``http://proxy:3128``, ``socks5h://host:1080``; curl ``-x`` syntax), or let
cron do the fetching and keep the manager off the network entirely::

        */30 * * * *  /path/to/offensive-agency/tools/fetch-feed.sh /var/lib/zeek/oa [PROXY]

``fetch-feed.sh`` makes a conditional (ETag) request and replaces
``hosts.ndjson`` atomically, only on a complete, sane download. Then set
``OffensiveAgency::feed_file /var/lib/zeek/oa/hosts.ndjson``; Zeek re-reads it
every ``refresh_interval``. If the cron job stops working, ``Feed_Problem``
(stale-data) fires once the newest entry is older than ``stale_after`` + 1 day.

ThreatDefence source
--------------------
`ThreatDefence/agentic-attack-detections
<https://github.com/ThreatDefence/agentic-attack-detections>`_ (MIT) curates
indicators from published reports of attacks by offensive AI agents
(Datadog, Microsoft, Wiz, CrowdStrike, Team Cymru, ...). Its IPs and domains
are operator infrastructure, not exposed consoles, so they barely overlap
with the offensive.agency feed. Off by default; enable with cron plus one
option::

        23 */6 * * *  /path/to/offensive-agency/tools/fetch-threatdefence.sh /var/lib/zeek/oa [PROXY]
        OffensiveAgency::td_file   /var/lib/zeek/oa/threatdefence.tsv

The script (needs ``python3``) fetches ``iocs/indicators.csv`` with an ETag,
keeps the IPv4 and domain rows, and writes the TSV atomically. Zeek re-reads
it every ``refresh_interval`` and syncs the Intel framework (source
``threatdefence``, inserts and removals). Filters, applied in Zeek so they
can change at runtime: confidence >= ``td_min_confidence``, IP rows past
upstream's ``review_by`` date, ranges, ``td_ignore_indicators`` (AI model
APIs, webhook.site, dnslog.cn, LLM relays, GitHub), rows whose context says
VPN exit or proxy, and domains a behavioural signature already covers.

Hits use the usual notice types (Outbound_To_Agent_Host,
Inbound_From_Agent_Host, Agent_Domain_Contact) with a message that says
"reported in offensive AI agent attacks", ``agents`` like ``artex:td-medium``,
``source=threatdefence`` in offensive_agency.log, and the report URL in
``$sub``. An address in both sources gives one notice with both contexts.

LBL add-on
----------
A site add-on with a notice policy and a site config file. It needs no second
``@load``: when ``scripts/lbl/lbl.cfg`` exists, loading the package loads the
add-on and registers the file::

        @load offensive-agency

Site settings (feed/ThreatDefence file locations, authorised scanners in
``ignore_hosts``, ``lbl_drop_inbound``, never-drop nets) live in that site
config file, which is never part of the public package. The package ships only
``scripts/lbl/lbl.cfg.example`` with placeholder values; copy it to
``scripts/lbl/lbl.cfg`` and fill it in (git ignores it). Without the file the
add-on is not loaded and the package runs with its defaults.

To keep the file elsewhere (do this with ``zkg``, whose upgrades replace the
installed package directory), load the add-on explicitly and register the file
in local.zeek::

        @load offensive-agency/lbl
        redef Config::config_files += { "/path/to/lbl.cfg" };

(``offensive-agency/lbl`` is the path for a zkg install; from a clone it is
``offensive-agency/scripts/lbl``.) Loading the add-on explicitly as well as
automatically does no harm. Setting ``OFFENSIVE_AGENCY_NO_SITE`` in Zeek's
environment switches the automatic loading off.

The add-on also loads ``scripts/lbl/notice-policy.zeek``: ACTION_LOG
(notice.log, no notice_alarm.log) for every finding; ACTION_EMAIL for
implant, local-listed, running-locally, outbound, domain, OAST and feed
problems; ACTION_DROP for external inbound sources only when
``lbl_drop_inbound`` is T. Drops are carried out by the site's existing drop
machinery (e.g. NetControl).

Each option lives in exactly one config file (the Config framework does not
order files). Host-specific values such as ``state_dir`` go in a separate
per-host config file that does not repeat site options. If a shared feed
copy stops being refreshed, every cluster raises ``Feed_Problem`` (stale-data).

Tests
-----
::

        cd tests && btest

Standalone TSV + JSON, Config-file options, feed failure, proxy fetch,
LBL add-on, ThreatDefence source and implant pairing (``extra.pcap``,
``make-trace-extra.py``), and a
real ZeroMQ cluster (manager, proxy, two workers both replaying the same trace;
every finding must still appear exactly once). The trace is synthetic and is
regenerated by ``tests/Traces/make-trace.py`` (scapy).

Attribution
-----------
Feed data: offensive.agency, data by ONYPHE. Free to use; please credit both.
Optional second source: ThreatDefence agentic-attack-detections, MIT
license, Copyright (c) ThreatDefence; the CyberStrikeAI check-in pairing
follows their analysis of the CyberStrikeAI source.
