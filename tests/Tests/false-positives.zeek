# @TEST-DOC: False-positive controls: IPs known only through URL resolution (shared Google/Vercel front-ends) are not watched unless watch_url_only_ips is set, and OAST signatures need a real callback label (not the bare domain, www or the service's nameservers).
#
# @TEST-EXEC: btest-bg-run zeek "zeek $PACKAGE/__load__.zeek ../test.zeek"
# @TEST-EXEC: btest-bg-wait 30
# @TEST-EXEC: btest-diff zeek/.stdout

@TEST-START-FILE test.zeek
redef exit_only_after_terminate = T;
redef OffensiveAgency::feed_file = getenv("TEST_FILES") + "/feed.ndjson";

# match_sig is module-internal: probe it from inside the module.
module OffensiveAgency;

function probe_sigs()
	{
	for ( _, n in vector("ns1.oast.pro", "ns2.oast.site", "oast.pro", "oast.online",
	                     "aws.oast.online", "lunch-menu.toast.site", "interact.sh",
	                     "dnslog.cn", "www.dnslog.cn",
	                     "c58bduhe008dovpvhvugcfemp9yyyyyyn.oast.pro",
	                     "data.c58bduhe008dovpvhvugcfemp9yyyyyyn.oast.fun",
	                     "c58bduhe008dovpvhvugcfemp9yyyyyyn.interact.sh",
	                     "a1b2c3.dnslog.cn", "user.a1b2c3.dnslog.cn") )
		{
		local sid = match_sig("dns", n, "");
		print fmt("%s -> %s", n, sid == "" ? "-" : sid);
		}
	}

global phase = 0;

event OffensiveAgency::feed_updated(n_ips: count, n_domains: count)
	{
	print fmt("watch_url_only_ips=%s: ips=%d domains=%d 45.33.1.13 watched=%s its domain watched=%s",
	          watch_url_only_ips, n_ips, n_domains, 45.33.1.13 in feed_hosts,
	          "artex.agent-console.example.net" in feed_domains);
	if ( ++phase == 1 )
		{
		probe_sigs();
		Config::set_value("OffensiveAgency::watch_url_only_ips", T);
		}
	else
		terminate();
	}
@TEST-END-FILE
