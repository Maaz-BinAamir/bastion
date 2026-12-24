#!/bin/bash
set -eu
binary=$(realpath "$1")
mkdir -p "$2"
out=$(realpath "$2")
arch=$(dpkg --print-architecture)
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
install -Dm755 "$binary" "$stage/usr/bin/bastion"
install -Dm755 packaging/storage.py "$stage/usr/lib/bastion/storage"
install -Dm644 examples/bastion.json "$stage/etc/bastion/bastion.json"
install -Dm644 examples/policies/workstation.json "$stage/etc/bastion/policies/workstation.json"
mkdir -p "$stage/DEBIAN" "$stage/usr/lib/systemd/system"
printf '%s\n' /etc/bastion/bastion.json /etc/bastion/policies/workstation.json > "$stage/DEBIAN/conffiles"
cat > "$stage/usr/lib/systemd/system/bastion-guard.service" <<'UNIT'
[Unit]
Description=Bastion offline guard
ConditionPathExists=/var/lib/bastion/checkpoints/snapshot
[Service]
EnvironmentFile=/etc/bastion/service.env
ExecStart=/usr/bin/bastion --config /etc/bastion/bastion.json guard /var/lib/bastion/checkpoints --uid ${ADMIN_UID}
ProtectSystem=strict
ReadWritePaths=/var/lib/bastion/checkpoints
NoNewPrivileges=yes
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
cat > "$stage/usr/lib/systemd/system/bastion.service" <<'UNIT'
[Unit]
Description=Bastion local management
Requires=bastion-guard.service
After=bastion-guard.service
[Service]
User=bastion
ExecStart=/usr/bin/bastion --config /etc/bastion/bastion.json manage /var/lib/bastion/admin /var/lib/bastion/checkpoints/guard.sock
ProtectSystem=strict
ReadWritePaths=/var/lib/bastion/admin
NoNewPrivileges=yes
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
install -m755 "$binary" "$out/bastion"
for rev in 1 2; do
cat > "$stage/DEBIAN/control" <<CONTROL
Package: bastion
Version: 0.1.0-$rev
Architecture: $arch
Maintainer: Bastion <local@localhost>
Depends: libc6 (>= 2.39), libgcc-s1, python3 (>= 3.11)
Description: Local IPv4 policy lab and administrator
CONTROL
dpkg-deb --root-owner-group -Zgzip --build "$stage" "$out/bastion-$rev.deb"
done
(cd "$out" && sha256sum bastion bastion-{1,2}.deb > SHA256SUMS && sha256sum -c SHA256SUMS)
