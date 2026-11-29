#!/usr/bin/env bash
# Range build B1, step R2: prove systemd-nspawn works inside a throwaway WSL2 distro.
# Run as root in the throwaway distro only:
#   wsl -d northstar-lab -u root --exec bash r2-proof.sh OUTDIR
# Makes one Ubuntu noble OS tree with debootstrap (inside the distro's own disk, which lives under
# C:\Users\owner\northstar-lab), boots two containers from it through overlay mounts, and checks:
#   proof 1: --network-bridge  (the container's veth is added to a bridge in the distro)
#   proof 2: --network-namespace-path  (the container runs inside a named network namespace whose
#            cable is on the same bridge; this is how the range plugs containers into Mission 6's zones)
# Each: systemd is PID 1, the container's systemd reaches "running" or "degraded" (failed units listed),
# it has its own /etc/hostname and accounts, and it pings across the bridge. Then saves the tree as a
# tarball in OUTDIR so later runs skip debootstrap, and removes both containers.
set -u
OUT="${1:-/root}"; mkdir -p "$OUT"
T=/var/lib/northstar/noble-base
H=/var/lib/northstar/hosts
PKGS=systemd,systemd-sysv,dbus,iproute2,iputils-ping,rsyslog,python3,openssh-server,nftables,busybox,git,openssl,curl,bind9-dnsutils,tcpdump,sudo,ca-certificates,ulogd2,procps,less
sec() { echo; echo "=== $(date -u +%H:%M:%SZ) $*"; }
peak() { awk '/MemTotal|MemAvailable/{printf "%s %d MB  ", $1, $2/1024}' /proc/meminfo; echo; }

sec "ENVIRONMENT"; date -u; grep PRETTY /etc/os-release; uname -r; systemctl --version | head -1
echo "is-system-running: $(systemctl is-system-running)"; id -un; peak; df -h / | tail -1

sec "APT: systemd-container and debootstrap in the distro"
export DEBIAN_FRONTEND=noninteractive
s=$(date +%s); apt-get update -qq; apt-get install -y -qq systemd-container debootstrap > "$OUT/apt.txt" 2>&1; echo "apt exit $?, $(( $(date +%s) - s )) s"
dpkg-query -W systemd-container debootstrap

sec "DEBOOTSTRAP noble (minbase, main and universe) into $T"
if [ -x "$T/usr/lib/systemd/systemd" ]; then echo "tree already there, kept"; else
  mkdir -p "$(dirname "$T")"; s=$(date +%s)
  debootstrap --variant=minbase --components=main,universe --include="$PKGS" noble "$T" http://archive.ubuntu.com/ubuntu > "$OUT/debootstrap.txt" 2>&1
  echo "debootstrap exit $?, $(( $(date +%s) - s )) s"; tail -2 "$OUT/debootstrap.txt"
fi
du -sh "$T" | cut -f1; ls "$T/usr/lib/systemd/systemd"; chroot "$T" dpkg-query -W systemd openssh-server rsyslog nftables ulogd2 busybox python3 git 2>&1

sec "BRIDGE brtest 10.99.0.1/24 in the distro"
ip link add brtest type bridge; ip addr add 10.99.0.1/24 dev brtest; ip link set brtest up; ip -br addr show brtest

sec "OVERLAYS: two hosts on one read-only base"
for h in p1 p2; do
  mkdir -p "$H/$h/upper" "$H/$h/work" "$H/$h/root"
  mount -t overlay "ns-$h" -o "lowerdir=$T,upperdir=$H/$h/upper,workdir=$H/$h/work" "$H/$h/root"; echo "mount $h exit $?"
  echo "$h" > "$H/$h/root/etc/hostname"
done
findmnt -t overlay -o TARGET,SOURCE | grep hosts

sec "PROOF 1: --network-bridge=brtest"
s=$(date +%s)
systemd-run --unit=ns-p1 --quiet systemd-nspawn --quiet --keep-unit --register=yes -D "$H/p1/root" -M p1 --network-bridge=brtest --boot
for i in $(seq 1 60); do st=$(systemctl -M p1 is-system-running 2>/dev/null); case "$st" in running|degraded) break;; esac; sleep 1; done
echo "p1 state: ${st:-none} after $(( $(date +%s) - s )) s"
systemctl -M p1 --failed --no-legend --no-pager
systemd-run -M p1 --wait -q -P cat /proc/1/comm
systemd-run -M p1 --wait -q -P sh -c 'ip addr add 10.99.0.2/24 dev host0 && ip link set host0 up && ip -br addr show host0 && cat /etc/hostname'
bridge link show | grep brtest
ping -c 2 -W 2 10.99.0.2 | tail -2

sec "PROOF 2: --network-namespace-path (a named netns cabled to the same bridge)"
ip netns add pn2; ip link add eth0 netns pn2 type veth peer name pn2-br; ip link set pn2-br master brtest; ip link set pn2-br up
ip -n pn2 addr add 10.99.0.3/24 dev eth0; ip -n pn2 link set eth0 up; ip -n pn2 link set lo up
s=$(date +%s)
systemd-run --unit=ns-p2 --quiet systemd-nspawn --quiet --keep-unit --register=yes -D "$H/p2/root" -M p2 --network-namespace-path=/run/netns/pn2 --boot
for i in $(seq 1 60); do st=$(systemctl -M p2 is-system-running 2>/dev/null); case "$st" in running|degraded) break;; esac; sleep 1; done
echo "p2 state: ${st:-none} after $(( $(date +%s) - s )) s"
systemctl -M p2 --failed --no-legend --no-pager
systemd-run -M p2 --wait -q -P cat /proc/1/comm
systemd-run -M p2 --wait -q -P sh -c 'ip -br addr; cat /etc/hostname; ping -c 2 -W 2 10.99.0.2 | tail -2; ping -c 2 -W 2 10.99.0.1 | tail -1'
echo "own accounts: p2 adds user only-in-p2"
systemd-run -M p2 --wait -q -P useradd only-in-p2
echo "in p2: $(grep -c only-in-p2 "$H/p2/root/etc/passwd")  in p1: $(grep -c only-in-p2 "$H/p1/root/etc/passwd")  in base: $(grep -c only-in-p2 "$T/etc/passwd")  in distro: $(grep -c only-in-p2 /etc/passwd)"
machinectl list --no-pager; peak

sec "SAVE THE TREE (so later runs skip debootstrap)"
s=$(date +%s); tar -C "$T" --numeric-owner -cf - . | gzip -1 > "$OUT/noble-base.tar.gz"; echo "tar exit $?, $(( $(date +%s) - s )) s"
ls -l "$OUT/noble-base.tar.gz"; sha256sum "$OUT/noble-base.tar.gz"

sec "TEARDOWN"
for m in p1 p2; do machinectl poweroff "$m"; done
for i in $(seq 1 30); do [ -z "$(machinectl list --no-legend)" ] && break; sleep 1; done
for h in p1 p2; do umount "$H/$h/root"; done
ip netns del pn2; ip link del brtest
echo "machinectl:"; machinectl list --no-legend; echo "netns:"; ip netns list; echo "overlays:"; findmnt -t overlay | grep -c hosts
sec "END"
