# @TEST-DOC: Site settings are picked up by loading the package alone. In a copy of the scripts directory with scripts/lbl/lbl.cfg.example (drops switched on) saved as scripts/lbl/lbl.cfg, one load of the package loads the site add-on and registers the file: same notice actions as the lbl-addon test, 3 ACTION_DROP. With OFFENSIVE_AGENCY_NO_SITE set, or without the file, the add-on is not loaded and no notice gets ACTION_EMAIL or ACTION_DROP.
#
# @TEST-EXEC: cp -r $PACKAGE pkg && sed 's/^\(OffensiveAgency::lbl_drop_inbound\).*/\1	T/' pkg/lbl/lbl.cfg.example > pkg/lbl/lbl.cfg
# @TEST-EXEC: env -u OFFENSIVE_AGENCY_NO_SITE zeek -C -r $TRACES/offensive-agency.pcap ./pkg/__load__.zeek $TEST_FILES/feed-ready.zeek %INPUT > loaded-auto.txt
# @TEST-EXEC: zeek-cut note src actions < notice.log > actions-auto.txt
# @TEST-EXEC: btest-diff actions-auto.txt
# @TEST-EXEC: test "$(cat loaded-auto.txt)" = "site add-on: loaded"
# @TEST-EXEC: test "$(grep -c ACTION_DROP actions-auto.txt)" = "3"
#
# Switched off by the environment variable.
# @TEST-EXEC: rm -f *.log
# @TEST-EXEC: OFFENSIVE_AGENCY_NO_SITE=1 zeek -C -r $TRACES/offensive-agency.pcap ./pkg/__load__.zeek $TEST_FILES/feed-ready.zeek %INPUT > loaded-off.txt
# @TEST-EXEC: test "$(cat loaded-off.txt)" = "site add-on: not loaded"
# @TEST-EXEC: ! zeek-cut actions < notice.log | grep -qE 'ACTION_EMAIL|ACTION_DROP'
#
# No site file.
# @TEST-EXEC: rm -f *.log pkg/lbl/lbl.cfg
# @TEST-EXEC: env -u OFFENSIVE_AGENCY_NO_SITE zeek -C -r $TRACES/offensive-agency.pcap ./pkg/__load__.zeek $TEST_FILES/feed-ready.zeek %INPUT > loaded-none.txt
# @TEST-EXEC: test "$(cat loaded-none.txt)" = "site add-on: not loaded"
# @TEST-EXEC: ! zeek-cut actions < notice.log | grep -qE 'ACTION_EMAIL|ACTION_DROP'

redef OffensiveAgency::feed_file = getenv("TEST_FILES") + "/feed.ndjson";

event zeek_init()
	{
@ifdef ( OffensiveAgency::lbl_drop_inbound )
	print "site add-on: loaded";
@else
	print "site add-on: not loaded";
@endif
	}
