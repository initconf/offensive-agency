##! offensive-agency: LBL site add-on.
##!
##! Loaded by the package's __load__.zeek when lbl.cfg exists next to this
##! file, so one line is enough:
##!
##!     @load offensive-agency
##!
##! Without that file it is not loaded; to use it with a config file kept
##! elsewhere, load it explicitly after the package:
##!
##!     @load offensive-agency/lbl
##!
##! It does two things:
##!   1. Defines the options a site config file sets (scanner allowlist,
##!      never-drop nets, drop switch). The package ships only
##!      lbl.cfg.example (placeholder values). The real site file is
##!      registered in one of two ways:
##!        - copy the example to lbl.cfg next to this file: the package
##!          then loads this add-on and registers the file by itself (git
##!          ignores *.cfg, so it is never committed by accident), or
##!        - keep it elsewhere, load this add-on, and register the file in
##!          local.zeek with
##!              redef Config::config_files += { "/path/to/lbl.cfg" };
##!      Never set the same option in two config files: the Config
##!      framework does not order files.
##!   2. Loads notice-policy.zeek: every finding goes to notice.log
##!      (ACTION_LOG), the ones that need a human today are also emailed,
##!      and, while lbl_drop_inbound is T, external inbound agent hosts get
##!      ACTION_DROP, executed by the site's drop machinery (e.g.
##!      NetControl). No ACTION_ALARM: nothing goes to notice_alarm.log.

@load policy/frameworks/notice/actions/drop
@load ../main

module OffensiveAgency;

export {
	## Add ACTION_DROP to inbound findings from external agent hosts.
	## Off by default; enable it from the site config file.
	option lbl_drop_inbound = F;

	## Never drop these, even when lbl_drop_inbound is on.
	option lbl_never_drop_nets: set[subnet] = {};

	## Notice types that are emailed (in addition to notice.log).
	option lbl_email_types: set[Notice::Type] = {
		OffensiveAgency::Agent_Implant_Or_Webshell,
		OffensiveAgency::Local_Host_Listed,
		OffensiveAgency::Agent_Running_Locally,
		OffensiveAgency::Outbound_To_Agent_Host,
		OffensiveAgency::Agent_Domain_Contact,
		OffensiveAgency::OAST_Callback_Lookup,
		OffensiveAgency::Feed_Problem,
	};
}

@load ./notice-policy

# A site config file next to this file is registered if it exists.
@if ( file_size(fmt("%s/lbl.cfg", @DIR)) >= 0 )
redef Config::config_files += { fmt("%s/lbl.cfg", @DIR) };
@endif
