# Built by scripts/package.sh, which leaves in %%{stage} the files to install.
%global debug_package %{nil}

Name:           aegis
Version:        0.1.0
Release:        6%{?dist}
Summary:        Security center for the Linux desktop
# MIT is that of gocryptfs, in aegis-gocryptfs, and BSD-3-Clause and Apache-2.0 those of what it includes.
License:        GPL-3.0-or-later AND MIT AND BSD-3-Clause AND Apache-2.0
URL:            https://github.com/merl-os/merlon-defender

Requires:       hicolor-icon-theme
Requires:       kf6-kirigami
Requires:       kf6-qqc2-desktop-style
# Encrypted vaults and the isolated viewer.
Requires:       bubblewrap
Requires:       fuse3
Requires:       gocryptfs
# Clears the clipboard after a while.
Requires:       wl-clipboard
Recommends:     %{name}-admin = %{version}-%{release}

%description
Security monitoring, audit and control for the Linux desktop: control center, command line tool,
Landlock sandbox, watchdog with a tray icon, and Dolphin menus.

%package admin
Summary:        Administrative operations and event bridge of Aegis
Requires:       polkit
Requires:       systemd

%description admin
Administration helper of Aegis, Polkit policies and the service of the EDR bridge.

%package defaults
Summary:        Aegis enabled for every account of a distribution
BuildArch:      noarch
Requires:       %{name} = %{version}-%{release}
Requires:       %{name}-admin = %{version}-%{release}
Requires(post): systemd

%description defaults
Starts the Aegis watchdog in every account, asks in its first session how to protect the computer,
and ships its kernel hardening, no memory dumps on disk, Wi-Fi MAC address randomization and privacy defaults. Meant for distribution images.

%install
cp -a %{stage}/. %{buildroot}/
%find_lang %{name}-ui

%check
desktop-file-validate %{buildroot}%{_datadir}/applications/*.desktop %{buildroot}%{_sysconfdir}/xdg/autostart/*.desktop

%post defaults
systemctl --no-reload --global preset aegis-watchd.service flatpak-auto-update.timer || :

%preun defaults
if [ $1 -eq 0 ]; then systemctl --no-reload --global disable aegis-watchd.service flatpak-auto-update.timer || :; fi

%files -f %{name}-ui.lang
%license %{_datadir}/licenses/%{name}
%{_bindir}/aegis-run
%{_bindir}/aegis-ui
%{_bindir}/aegis-watchd
%{_bindir}/aegisctl
%{_bindir}/juego-aislado
%{_libexecdir}/aegis-gocryptfs
%{_datadir}/applications/io.aegis.ControlCenter.desktop
%{_datadir}/icons/hicolor/scalable/apps/merlon-security*.svg
%{_datadir}/kio/servicemenus/aegis-*.desktop
/usr/lib/systemd/user/aegis-watchd.service

%files admin
%license %{_datadir}/licenses/%{name}-admin
%{_libexecdir}/aegis-admin
%{_libexecdir}/aegis-edr-bridge
%{_datadir}/polkit-1/actions/io.github.catunlock.aegis.policy

%files defaults
%license %{_datadir}/licenses/%{name}-defaults
%config(noreplace) %{_sysconfdir}/xdg/autostart/io.aegis.Setup.desktop
/usr/lib/systemd/user/flatpak-auto-update.service
/usr/lib/systemd/user/flatpak-auto-update.timer
/usr/lib/systemd/user-preset/80-aegis.preset
%config(noreplace) %{_sysconfdir}/sysctl.d/99-aegis-hardening.conf
%config(noreplace) %{_sysconfdir}/sysctl.d/99-aegis-coredump.conf
%dir %{_sysconfdir}/systemd/coredump.conf.d
%config(noreplace) %{_sysconfdir}/systemd/coredump.conf.d/99-aegis-coredump.conf
%config(noreplace) %{_sysconfdir}/NetworkManager/conf.d/99-aegis-mac-randomization.conf
%dir %{_sysconfdir}/chromium
%dir %{_sysconfdir}/chromium/policies
%dir %{_sysconfdir}/chromium/policies/managed
%config(noreplace) %{_sysconfdir}/chromium/policies/managed/10-privacy-webrtc.json
%dir %{_sysconfdir}/firefox
%dir %{_sysconfdir}/firefox/policies
%config(noreplace) %{_sysconfdir}/firefox/policies/policies.json
%dir %{_sysconfdir}/skel/.config
%dir %{_sysconfdir}/skel/.config/aegis
%config(noreplace) %{_sysconfdir}/skel/.config/aegis/privacy.toml
