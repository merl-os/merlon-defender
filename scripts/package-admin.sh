#!/usr/bin/env bash
# Build the system package from release artifacts as an unprivileged user.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $(id -u) == 0 ]]; then
    echo "Construye el paquete desde una cuenta sin privilegios." >&2
    exit 1
fi
top=$(mktemp -d "$PWD/target/aegis-rpm-XXXXXXXX")
mkdir -p "$top"/{SOURCES,SPECS}
for binary in aegis-admin aegis-edr-bridge; do
    install -m 755 "target/release/$binary" "$top/SOURCES/$binary"
done
"$top/SOURCES/aegis-admin" --print-policy >"$top/SOURCES/io.github.catunlock.aegis.policy"
install -m 644 LICENSE "$top/SOURCES/LICENSE"
cat > "$top/SPECS/aegis-admin.spec" <<'SPEC'
%global debug_package %{nil}
Name: aegis-admin
Version: 0.1.0
Release: 1%{?dist}
Summary: Operaciones administrativas y puente de eventos de Aegis
License: GPL-3.0-or-later
Source0: aegis-admin
Source1: aegis-edr-bridge
Source2: io.github.catunlock.aegis.policy
Source3: LICENSE
Requires: polkit
Requires: systemd

%description
Asistente de administración de Aegis, políticas de Polkit y servicio del puente EDR.

%install
install -Dm755 %{SOURCE0} %{buildroot}%{_libexecdir}/aegis-admin
install -Dm755 %{SOURCE1} %{buildroot}%{_libexecdir}/aegis-edr-bridge
install -Dm644 %{SOURCE2} %{buildroot}%{_datadir}/polkit-1/actions/io.github.catunlock.aegis.policy
install -Dm644 %{SOURCE3} %{buildroot}%{_licensedir}/%{name}/LICENSE

%files
%{_libexecdir}/aegis-admin
%{_libexecdir}/aegis-edr-bridge
%{_datadir}/polkit-1/actions/io.github.catunlock.aegis.policy
%license %{_licensedir}/%{name}/LICENSE
SPEC
rpmbuild --define "_topdir $top" -bb "$top/SPECS/aegis-admin.spec"
cp "$top"/RPMS/*/aegis-admin-*.rpm target/
