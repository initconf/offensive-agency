##! offensive-agency: detect offensive AI agent infrastructure and activity.
##!
##! Pulls the offensive.agency feed (https://www.offensive.agency/api, data by
##! ONYPHE) on the manager, syncs its IPs and domains into the Intel framework,
##! and adds behavioural signatures of the tracked agents. See README.rst.
##!
##! Configuration is done with Config framework options; copy
##! offensive-agency.cfg.example, edit it, and add it to Config::config_files.
##! Set Site::local_nets: direction (inbound/outbound/local) drives every
##! notice decision.

@load ./main
@load ./feed
@load ./threatdefence
@load ./intel-match
@load ./traces

# Site configuration, picked up without a second @load: if scripts/lbl/lbl.cfg exists, the site
# add-on (./lbl) is loaded. It registers that file with the Config framework and adds the site
# notice policy. The package ships only scripts/lbl/lbl.cfg.example, so a fresh install runs with the
# defaults. Setting OFFENSIVE_AGENCY_NO_SITE in the environment skips this (the tests use it, so
# that they give the same results with and without a site file).
@if ( getenv("OFFENSIVE_AGENCY_NO_SITE") == "" && file_size(fmt("%s/lbl/lbl.cfg", @DIR)) >= 0 )
@load ./lbl
@endif
