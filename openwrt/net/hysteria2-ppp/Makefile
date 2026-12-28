# SPDX-License-Identifier: MIT

include $(TOPDIR)/rules.mk

PKG_NAME:=hysteria2-ppp
PKG_VERSION:=2.10.0
PKG_RELEASE:=1

PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION).tar.gz
PKG_SOURCE_URL:=https://codeload.github.com/luunarrr/hysteria/tar.gz/refs/heads/master?
PKG_HASH:=skip
PKG_BUILD_DIR:=$(BUILD_DIR)/hysteria-master

PKG_LICENSE:=MIT
PKG_LICENSE_FILE:=LICENSE

PKG_BUILD_DEPENDS:=golang/host
PKG_BUILD_PARALLEL:=1
PKG_BUILD_FLAGS:=no-mips16

GO_PKG:=github.com/apernet/hysteria
GO_PKG_BUILD_PKG:=$(GO_PKG)/app/v2
GO_PKG_LDFLAGS_X:= \
	$(GO_PKG)/app/v2/cmd.appVersion=v$(PKG_VERSION) \
	$(GO_PKG)/app/v2/cmd.appType=release \
	$(GO_PKG)/app/v2/cmd.appPlatform=$(GO_OS) \
	$(GO_PKG)/app/v2/cmd.appArch=$(GO_ARCH)

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/golang/golang-package.mk

define Package/hysteria2-ppp
  SECTION:=net
  CATEGORY:=Network
  TITLE:=A feature-packed proxy tool based on QUIC, with PPP support
  URL:=https://github.com/luunarrr/hysteria
  # ppp-multilink by name, rather than "whichever variant is installed".
  #
  # OpenWrt builds one source twice -- "ppp" with multilink off, "ppp-multilink"
  # with it on. They are two VARIANTs of the same directory: they install the
  # same /usr/sbin/pppd and declare no PROVIDES, no CONFLICTS and no
  # ALTERNATIVES between them.
  #
  # A pair of conditional dependencies,
  # "+PACKAGE_ppp:ppp +PACKAGE_ppp-multilink:ppp-multilink", does not express
  # "either build". A single link works with either, but an SDK selects both
  # symbols, so both conditionals fire and the built package asks for BOTH
  # variants at once --
  #
  #	depends:libc ca-bundle ppp ppp-multilink
  #
  # -- which is two packages owning one file, and a dependency no resolver can
  # satisfy as written. That is observable only in the packaged metadata, never
  # at build time.
  #
  # Naming one build settles it, and which one is not a judgement call: bundling
  # access concentrators is what this package exists for, and it does not work
  # without the multilink pppd.
  #
  # No @(...) Kconfig guard is needed. A plain "+ppp-multilink" both selects the
  # package at build time and depends on it at runtime, so an image cannot
  # select this package and ship no /usr/sbin/pppd at all -- at which point
  # hysteria.sh would exit at its first line and the protocol would be absent
  # from LuCI with nothing logged.
  #
  # A router carrying stock "ppp" still has to be swapped over by hand, and no
  # packaging change here can avoid it: package-pack.mk emits "provides" into the
  # apk metadata but drops CONFLICTS entirely, so there is no way to tell apk that
  # these two replace each other. What it reports instead is the collision on
  # /usr/sbin/pppd. The description below says so.
  #
  # rpcd is named explicitly even though it is in every practical image: the link
  # status object is installed into its plugin directory, and a package that drops
  # a file into a directory owned by another package should say so. jsonfilter
  # and ubus are packages of their own that the base system installs.
  #
  # connectivityd is a dependency because the dial gate is on by default: a
  # hysteria interface waits for its uplink to be confirmed working before it
  # dials, and the thing that confirms it has to be on the router.
  #
  # The runtime check in hysteria2-ppp-dialgatelib is there as well, because a
  # dependency is not a guarantee. A forced removal of connectivityd,
  # "/etc/init.d/connectivityd disable" and "option enabled 0" all leave this
  # package installed with nothing to ask, and all three are read as "dial".
  #
  # connectivityd is not in this repository and not in the OpenWrt feeds. It is
  # a package of luunarrr/openwrt-feed, the feed that also builds this one, so
  # that feed has to carry connectivityd before it carries a build of this
  # Makefile. The OpenWrt build does not stop on a dependency it cannot find:
  # it builds the package, and the package then names a dependency no
  # repository can satisfy and cannot be installed.
  DEPENDS:=$(GO_ARCH_DEPENDS) +ca-bundle +rpcd +ppp-multilink +connectivityd +ucode +ucode-mod-ubus +ucode-mod-uloop +ucode-mod-fs +ucode-mod-socket
endef

define Package/hysteria2-ppp/description
  Hysteria is a feature-packed network utility optimized for networks
  of poor quality powered by a custom version of the QUIC protocol.

  This build is made from the luunarrr/hysteria master branch, which adds
  PPP over Hysteria2 and camouflage. PPP sessions are established by
  pppd, provided by the ppp-multilink package.

  Two ways to run it are installed. The hysteria init script runs it as a
  standalone service configured through /etc/config/hysteria. The netifd
  protocol handler exposes it as an interface protocol, so a hysteria link
  can be declared in /etc/config/network like any other PPP protocol and
  managed with ifup/ifdown, firewall zones and routing metrics.

  The protocol handler carries one interface over several access concentrators
  at once, bundling them with Multilink PPP at the LNS. That needs a pppd built
  with multilink, which on OpenWrt is a separate build of the same source, so
  this package depends on ppp-multilink rather than on ppp.

  The two are variants of one directory: they install the same /usr/sbin/pppd
  and neither declares a conflict with the other. That is not something the
  packaging can express -- a CONFLICTS list never reaches apk metadata -- so a
  router carrying stock ppp has to be swapped over explicitly rather than by
  dependency resolution, and until it is, what a package manager reports is the
  collision on /usr/sbin/pppd rather than anything about multilink. On an
  opkg-based image:

    opkg remove ppp --force-depends && opkg install ppp-multilink

  When building an image, select ppp-multilink instead of ppp.

  A hysteria interface does not dial until the WAN it is built on has been
  confirmed to work. connectivityd measures that WAN and publishes a verdict;
  until that verdict is "full" the interface waits rather than redialling into a
  login page every half minute and reporting nothing an operator can act on.
  This dial gate is on by default. Only the tunnel waits: the LAN side of the
  router and every other interface work as they did.

  "option connectivity_gate" on the interface says which verdict governs it.
  The name of a WAN makes it that uplink's verdict, which is the setting for a
  router with more than one WAN. Unset, or "1", "yes", "on", "true" or "auto",
  makes it the rollup over every uplink: the interface waits only while no
  uplink on the router is confirmed working. "0", "no", "off", "false" or
  "disabled" turns the gate off for that interface. A name that is neither an
  interface nor an uplink connectivityd is configured with is reported in the
  log, and the gate is not applied: the interface dials, and a hold that stands
  on it is released.

  The wait has no limit of time while connectivityd is running and able to
  measure. "full" is the only verdict that counts as confirmation: a captive
  portal, a WAN whose probes do not come back, one with no route and one nobody
  has looked at yet are all WANs a QUIC handshake has nothing to succeed
  against. The wait ends without "full" when no verdict can come: connectivityd
  is removed or disabled, it is enabled but not running, or it reports that it
  cannot probe the uplink. The interface then dials. A wait that has started
  and ends without "full" writes one line to the log that says which of these
  it was. The set-up writes no line when connectivityd is removed or disabled
  before it starts, and none when the option holds a value that cannot be a
  name. An announcement or the sweeper that releases a hold writes one line to
  the log, with the reason.

  The option is read again while the interface waits, so turning the gate off
  or naming another uplink takes effect within about fifteen seconds of "uci
  commit network", with no ifdown and ifup. "ifdown" ends a wait at once. The
  gate is not applied to an interface that has "option unnumbered".

  "hysteria-ppp-status" and the ubus object "hysteria" show an interface that
  waits, and say what it waits for.

  A hysteria interface also keeps the router's own packets to its servers out of
  the tunnel those packets are riding in. A packet this router originates has no
  inbound interface, so the policy rules that separate tunnelled traffic never
  match it and the main routing table is the only thing that can choose its path
  -- and the moment the tunnel's default route beats the WAN's there, the tunnel
  is trying to reach its server through itself. Each link installs a host route
  to the address it actually dialled, through the next hop the WAN would have
  used, which beats any default without touching the tunnel's own. It is removed
  when the link goes and swept if the process that installed it was killed. Each
  client checks its route every 5 seconds while its session is up. Set
  "option nohostroute 1" on the interface to turn it off; nothing is installed if
  no route outside the tunnel can reach the server, so a misconfigured uplink
  leaves the table exactly as it found it rather than black-holing the server.
  That option is read when the interface is set up, so a change to it applies
  at the next ifup of the interface. "hysteria-ppp-status" and
  "ubus call hysteria status" show the route of each link, and say when the
  option turns it off.

  Neither of these adds a netifd protocol option, so neither needs a netifd
  restart. Both read their setting straight out of UCI with config_get rather
  than declaring it to netifd -- netifd caches a protocol's parameter list from
  the single dump it does at startup and silently drops anything not in it, so a
  declared option would have needed the whole router's interfaces taken down
  before it did anything at all. For the same reason netifd does not restart
  the interface when one of them changes.

  "option mtu" is the link MRU of each server, 1390 when it is not set. Each
  client stores the link MRU that its session with the server supports in
  /var/run/hysteria-<interface>-<slot>.mtu, with the configured figure it was
  measured against and a key of its client configuration. The next bring-up
  starts pppd at the smallest figure the configured slots have stored, when
  that is below the configured one. A stored figure never raises the link MRU
  above the configured one. A record made for another client configuration or
  another configured figure is removed, and the log says so. pppd cannot change
  the MRU of a session that is up, so a figure stored after the bring-up
  applies at the next ifup; "hysteria-ppp-status" shows it until then. Where
  the path carries less than the link MRU in one datagram, the larger PPP
  frames are sent as fragments, and "hysteria-ppp-status" gives that figure
  for the link. With "option config_file" the client takes its figure from
  ppp.mtu of that file, while pppd and the comparison above use "option mtu"
  (1390 when it is not set). The two must be equal for a stored figure to be
  used; when they are not, the record is removed at each bring-up and the log
  says so.

  IPv6 needs an interface MTU of 1280. One server gives an interface MTU equal
  to its link MRU. A bundle gives six octets less, so it needs a link MRU of
  1286. When the link MRU is below that, the interface still comes up for
  IPv4: IPv6 is turned off for that bring-up, the log says why at daemon.err
  with the figures and the slot they came from, and netifd is given the error
  IPV6_MTU_TOO_SMALL. netifd shows that error only while the interface comes
  up. While the tunnel is up the state is in the status document of the ubus
  object "hysteria" (ipv6, ipv6_cause), in the output of "hysteria-ppp-status"
  and in the log line of the bring-up. The link MRU is never raised to make
  room for IPv6, because a frame larger than the link carries is lost.
  "hysteria-ppp-status" and the ubus object "hysteria" say which of these it
  is: IPv6 can run, the MTU is too small, or the operator turned IPv6 off with
  "option ipv6 0".

  The files under /var/run that can hold a credential -- the client
  configuration of each server, the pppd options of the holder and of each
  member, and the environment of the link supervisors -- are created with mode
  600 and are never readable by another user, not even between their creation
  and the first line written to them.
endef

define Package/hysteria2-ppp/conffiles
/etc/config/hysteria
endef

# netifd globs /lib/netifd/proto/*.sh exactly once, from proto_shell_init() during
# main(), and never again -- netifd_init_script_handlers() does one glob("./*.sh")
# and popen()s each match as "<script> '' dump". A handler dropped into a running
# system is therefore invisible: "ubus call network get_proto_handlers" does not
# list it, and LuCI asks netifd for that list before it loads any protocol JS, so
# the interface protocol is simply absent from the dropdown with nothing logged.
#
# "reload" does not fix it. netifd_reload() is "return config_init_all()", which
# re-reads /etc/config/network and no more, and that is what /etc/init.d/network
# reload maps onto. Only a restart re-execs netifd and re-globs the directory.
#
# The postinst does not run "ubus call network restart" itself, because that is
# the wrong trade. What the restart buys is registration, which is needed exactly
# once -- on the first install, before any hysteria interface can exist to be
# disturbed. What it costs is every interface on the router going down, on every
# upgrade, forever: netifd_restart() is interface_set_down(NULL), which walks the
# whole interface list, and it runs inside the ubus handler before the reply. That
# bill falls due at the worst possible moment, because the router is being
# upgraded over its own network from a feed reached over that same network -- so
# the restart takes down the WAN carrying the apk transaction and the operator's
# SSH session with it, and an install that cuts the connection it arrived over
# cannot report whether it finished. It also re-execs after one second without
# killing its children, which for this package means pppd and hysteria2-ppp are
# orphaned rather than stopped, PPP teardown being nowhere near that quick.
#
# On an upgrade it buys nothing anyway. Only the script PATH is kept; netifd
# fork+execs the file fresh for every setup and teardown, so a replaced
# hysteria.sh takes effect on the next ifup with nothing restarted.
#
# One thing besides the flags IS frozen at that first glob, and it is the reason
# this is a checklist item rather than a free lunch: the "config" array of the
# dump becomes the protocol's config_params, and config_parse_interface() runs
# every hysteria section through uci_to_blob() against that cached list. An option
# not in it is dropped before the handler ever sees it. So a release that adds or
# renames a proto_config_add_* in hysteria_init_config, or changes available /
# no_device / lasterror, does need a netifd restart -- and until it happens the
# new option is silently ignored with nothing logged. Adding an option to
# hysteria.sh therefore means saying so in the release notes.
#
# So this says what happened and leaves the decision with the operator, who is the
# one who knows whether the link they are talking over can be dropped right now.
# Nothing is silently broken by waiting: an interface already configured keeps
# running on the registration netifd already has. It is also what upstream does --
# neither ppp nor wireguard-tools restarts anything from postinst, and both ship
# handlers into this same directory.
#
# IPKG_INSTROOT is non-empty while the package manager is populating an offline
# rootfs at image build time. Nothing is running to restart then, and netifd's
# first start on the real device already sees the handler.
define Package/hysteria2-ppp/postinst
[ -n "$${IPKG_INSTROOT}" ] && exit 0

# Every dial gate hold lifted, before anything else this script does.
#
# The prerm below lifts them too, and on a removal that is where it happens. On
# an UPGRADE it does not happen there at all: apk, which is what this feed
# targets, runs prerm only when a package is being removed. opkg runs it on both.
# So an apk upgrade replaces every file in the package with the holds still
# standing and the sweeper -- the thing that releases a hold when no
# announcement comes -- killed along with the files it was reading. What is
# left is an interface netifd has marked unavailable, that ifup will not start,
# with nothing on the router that knows why or could set it back. That is the
# same outage the prerm exists to prevent, arriving through the door the prerm
# does not cover.
#
# postinst is the one script both installers run in both cases, so it is where
# the upgrade is covered. Doing it twice under opkg costs nothing: "open" with no
# arguments lifts what it finds, and on a router with no holds it finds nothing
# and says nothing to netifd.
#
# The new files are already unpacked by the time this runs, so this is the new
# front end lifting the old front end's holds -- which is fine, the gate file is
# the record and both versions read it.
#
# Before the registration check below rather than after it, and that ordering is
# the whole point: that check exits early precisely on an upgrade.
[ -x /usr/libexec/hysteria2-ppp-dialgate ] && /usr/libexec/hysteria2-ppp-dialgate open

# Already registered means an upgrade, and an upgrade has nothing to announce.
# jsonfilter rather than grep because get_proto_handlers returns an object keyed
# by protocol name and a substring match would accept a key that merely contains
# it; it is a package of its own that the base system installs. A
# scalar is selected rather than the handler object because jsonfilter prints
# nothing for a missing path either way, and a scalar makes "found" unambiguous.
# ubus not answering at all means netifd is not running, which its own next start
# resolves -- so that case takes the notice too, harmlessly.
registered=$$(ubus call network get_proto_handlers 2>/dev/null | jsonfilter -q -e '@.hysteria.no_device')
[ -n "$$registered" ] && exit 0

# Straight to stdout, not backgrounded and not through logger. apk pipes a
# script's stdout and stderr and prefixes each line, so this reaches the console;
# anything left holding those descriptors after the script exits hangs apk
# outright.
cat <<'EOF'
hysteria2-ppp: the "hysteria" interface protocol is installed but not yet
registered. netifd reads /lib/netifd/proto/ only when it starts, so the protocol
will not appear in LuCI or accept ifup until the network is restarted:

    ubus call network restart

That drops every interface on the router, including the one you are most likely
connected over. Nothing is waiting on it -- run it when that is acceptable, or
just reboot.
EOF

exit 0
endef

# Every dial gate hold lifted before the files that could lift it go away.
#
# A hold is half a gate file and half netifd's "available" flag, and only the
# first half is this package's to remove. Uninstalling without this leaves netifd
# holding an interface unavailable with nothing on the router that knows why or
# could set it back -- an interface that is down, cannot be brought up with ifup,
# and has no error to explain itself. That is the worst outage this feature can
# produce and it is produced by removing it.
#
# The library is called rather than reimplemented here. What "lift a hold" means
# is four lines of ordering, a lock and a refusal, and a second copy of it in a
# Makefile is a second copy that will be wrong.
#
# Which installer runs which script is why this is not the only place holds are
# lifted. opkg runs prerm on an upgrade as well as on a removal; apk, which is
# what this feed targets, runs it only on a removal, and postinst on both. So
# this covers the removal and the postinst above covers the upgrade, and the two
# overlap harmlessly wherever both run.
#
# Stopping the sweeper is the other half of what "open" with no arguments does,
# and on the upgrade path it is the half that matters: the sweeper is a
# long-running shell script, and replacing the file underneath a running one is
# not something a shell reading its script incrementally survives. The sweeper
# the hysteria init script registers is started again by procd, from the new
# file; one that an announcement started is replaced by the next announcement.
#
# IPKG_INSTROOT is non-empty while an offline rootfs is being populated at image
# build time, where nothing is running to have a hold on. The explicit exit 0 at
# the end is load-bearing: a "[ -x ... ] && cmd" that finds no file returns
# failure, and a prerm that fails aborts the removal.
define Package/hysteria2-ppp/prerm
[ -n "$${IPKG_INSTROOT}" ] && exit 0

[ -x /usr/libexec/hysteria2-ppp-dialgate ] && /usr/libexec/hysteria2-ppp-dialgate open

exit 0
endef

define Package/hysteria2-ppp/install
	$(call GoPackage/Package/Install/Bin,$(PKG_INSTALL_DIR))
	$(INSTALL_DIR) $(1)/usr/bin/
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/usr/bin/app $(1)/usr/bin/hysteria2-ppp

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/hysteria.init $(1)/etc/init.d/hysteria

	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/hysteria.config $(1)/etc/config/hysteria

	$(INSTALL_DIR) $(1)/etc/sysctl.d
	$(INSTALL_CONF) ./files/hysteria-ppp.sysctl $(1)/etc/sysctl.d/12-hysteria-ppp.conf

	$(INSTALL_DIR) $(1)/lib/netifd/proto
	$(INSTALL_BIN) ./files/hysteria.sh $(1)/lib/netifd/proto/hysteria.sh

	# Multilink PPP. The ip-up/ip-down wrappers chain to netifd's own scripts
	# after publishing whether a bundle was created; the dialer is the pty command
	# for the pppd netifd runs, and the link helper supervises the rest. Both of
	# the latter source the common file for the server claim pool.
	$(INSTALL_DIR) $(1)/lib/netifd
	$(INSTALL_BIN) ./files/hysteria-ppp-up $(1)/lib/netifd/hysteria-ppp-up
	$(INSTALL_BIN) ./files/hysteria-ppp-down $(1)/lib/netifd/hysteria-ppp-down

	$(INSTALL_DIR) $(1)/usr/libexec
	$(INSTALL_DATA) ./files/hysteria-ppp-common $(1)/usr/libexec/hysteria2-ppp-common
	$(INSTALL_BIN) ./files/hysteria-ppp-dial $(1)/usr/libexec/hysteria2-ppp-dial
	$(INSTALL_BIN) ./files/hysteria-ppp-link $(1)/usr/libexec/hysteria2-ppp-link

	# Which servers a bundle is actually connected to. The collector is a library
	# with two formatters over it, rather than a formatter each, so the status
	# page and the command line cannot report different things about one router.
	# INSTALL_DATA for the library because it is sourced and never executed --
	# the same treatment the common file above gets.
	$(INSTALL_DATA) ./files/hysteria-ppp-statuslib $(1)/usr/libexec/hysteria2-ppp-statuslib

	# The connectivity dial gate. The library is INSTALL_DATA because it is
	# sourced and never executed, exactly like the two above it; the front end is
	# INSTALL_BIN because the hotplug script runs it, it re-execs itself as the
	# sweeper, and the init script above registers it with procd as the sweeper
	# that is started again when it dies.
	$(INSTALL_DATA) ./files/hysteria-ppp-dialgatelib $(1)/usr/libexec/hysteria2-ppp-dialgatelib
	$(INSTALL_BIN) ./files/hysteria-ppp-dialgate $(1)/usr/libexec/hysteria2-ppp-dialgate

	# INSTALL_DATA, 0644, and that is not an oversight: /sbin/hotplug-call SOURCES
	# every file it finds in a class directory rather than executing them, so an
	# executable bit here would say something about this file that is not true.
	# connectivityd's own 00-README in the same directory says the same thing.
	#
	# The directory is created here as well as by connectivityd, even though the
	# dependency above means connectivityd is installed and has created it. A
	# package that drops a file into a directory owns creating it: an operator who
	# removes connectivityd with --force-depends leaves this file behind, and a
	# reinstall must not depend on the order the two packages happen to unpack in.
	$(INSTALL_DIR) $(1)/etc/hotplug.d/connectivity
	$(INSTALL_DATA) ./files/hysteria-connectivity-hotplug $(1)/etc/hotplug.d/connectivity/20-hysteria

	$(INSTALL_DIR) $(1)/usr/libexec/rpcd
	$(INSTALL_BIN) ./files/hysteria-rpcd $(1)/usr/libexec/rpcd/hysteria

	$(INSTALL_DIR) $(1)/usr/share/ucode/hysteria
	$(INSTALL_DATA) ./files/hysteria-state.uc $(1)/usr/share/ucode/hysteria/state.uc

	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) ./files/hysteria-mgr $(1)/usr/sbin/hysteria-mgr

	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) ./files/hysteria-ppp-status $(1)/usr/bin/hysteria-ppp-status
endef

$(eval $(call GoBinPackage,hysteria2-ppp))
$(eval $(call BuildPackage,hysteria2-ppp))
