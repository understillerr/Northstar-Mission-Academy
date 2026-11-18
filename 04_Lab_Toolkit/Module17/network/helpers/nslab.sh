#!/usr/bin/env bash
# Run a lab script as namespace "root" with its own /run, so `ip netns` works.
# usage, from the extracted kit folder: bash helpers/nslab.sh ./capture-lab.sh   (general form: SCRIPT [args]; no real root needed)
# Use a fresh copy of the kit without lab.pcap and lab.sha256: capture-lab.sh refuses to overwrite them.
# Inside: ip netns add/exec, veth, bridges, routes, nft all work.
# capture-lab.sh captures with: ip netns exec NS python3 helpers/pcapture.py IFACE OUT.pcap SECONDS &
# then read OUT.pcap with plain `tcpdump -nn -r OUT.pcap` (outside or inside).
# curl: proxy vars are cleared here.
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy no_proxy NO_PROXY
exec unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && exec bash "$@"' _ "$@"
