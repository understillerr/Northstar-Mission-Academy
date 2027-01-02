# Mission 4: Restore the connection to Northstar Research’s internal portal

Module 4: How data moves

## Briefing

It's 08:40 on a Monday. A Northstar researcher sends the help desk a one-line ticket: "portal.lab.test (10.20.40.10) won't load from my workstation." Nobody else has complained yet, and the IT lead wants an answer before the grant team logs in at 10:00.

Your assignment: find out why the workstation can't reach the research portal, fix every problem between them, and prove the connection works end to end. "It works now" isn't enough. Northstar wants to know *what* was broken, *where*, and the evidence for each claim, because a fault nobody understands comes back.

You'll build a small copy of the network yourself, in your Linux terminal, with a setup script. It creates three virtual hosts: the researcher's workstation (`ws`), Northstar's router (`rtr`) and the portal server (`portal`), wired together with virtual cables. More than one thing is broken. Work methodically, one layer at a time, and don't trust your first guess. Plan for two to three hours.

The virtual hosts are **network namespaces**: separate copies of the Linux networking stack, each with its own interfaces, addresses and routes, running inside the lab. You met them as lab equipment in [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1). The one new habit is that every command runs *inside* a host with `ip netns exec <host>`, so `ip netns exec ws ip route` shows the workstation's routing table, not the lab shell's own.

## Before you start

This Mission uses only what Modules 1 to 4 taught. Reread these if anything below is unfamiliar:

- [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1): troubleshooting from the bottom layer up.
- [IP addressing and subnets](04-02_ip-addressing.md) (Lesson 4.2): whether two addresses are on the same subnet.
- [Local networks and switching](04-03_switching.md) (Lesson 4.3): link state and the neighbor (ARP) cache.
- [TCP, UDP and ports](04-04_tcp-udp.md) (Lesson 4.4): listening sockets, what a bind address exposes, and what a reset means.
- [Routing and translation](04-05_routing-and-nat.md) (Lesson 4.5): default gateways, `ip route get` and return paths.
- [Capturing and reading packets](04-06_packet-capture.md) (Lesson 4.6): capturing on an interface and the layer-by-layer diagnostic order.
- [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6): the seven-field evidence note and the executive summary.
- Your terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. None of the lab steps needs `sudo`.

You need `ip`, `ping`, `curl`, `ss`, `tcpdump`, `python3` and `unshare`. WSL2 Ubuntu 24.04 has all of them except `tcpdump`, which you installed in [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1). On the Ubuntu lab guest, the lab line also needs Ubuntu's user namespace restriction turned off for the session, with the `sysctl` line from that lesson; without it, `unshare` stops with `Operation not permitted`. `tcpdump` or `curl` may also be missing there. This install is for the lab guest only, and it's the only `sudo` this Mission ever needs:

**Linux**
```
# Install tcpdump and curl
sudo apt install tcpdump curl
```

No snapshot needed: apart from that install, the Mission changes nothing outside `~/m4lab/mission`, and the lab disappears when you leave it.

This Mission runs no attack tools. Every packet stays inside the lab's own network namespaces: the three hosts aren't connected to your real network at all.

**Set up the scenario.** This block makes the Mission folder, `~/m4lab/mission`, enters it and creates `setup-mission-4.sh` there. Read the script first (never run a script you haven't read). Don't fix anything yet, and don't reread the script after running it: diagnose the network the way you would one you'd never seen.

**Linux**

```bash
# Make the Mission folder (-p: no error if it exists) and move into it
mkdir -p ~/m4lab/mission && cd ~/m4lab/mission
# Write setup-mission-4.sh (up to SH): builds the broken copy of Northstar's network; its own comments say what each part does
cat > setup-mission-4.sh <<'SH'
#!/usr/bin/env bash
# Mission 4 setup: builds a small, broken copy of Northstar's network using
# network namespaces. Nothing leaves the lab, and nothing here needs sudo.
# Run it only through the Mission's line, from ~/m4lab/mission:
#   unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash setup-mission-4.sh && exec bash'
# Type exit to leave the lab: it stops and disappears. Run the line again to rebuild it.
set -euo pipefail
PORTAL_DIR="${PORTAL_DIR:-$HOME/m4lab/mission/portal}"

# Refuse to run outside a private user namespace (with sudo, for example),
# so this script can never change your real network.
read -r _ _ map_count < /proc/self/uid_map
if [ "$map_count" = 4294967295 ]; then
  echo "Run this only through the unshare line in Mission 4, never with sudo." >&2
  exit 1
fi

if ip netns list | grep -qE '^(ws|rtr|portal)( |$)'; then
  echo "The Mission 4 lab already exists in this shell. Type exit, then run the unshare line again." >&2
  exit 1
fi

# Stops every process in the three hosts and removes them.
teardown() {
  for ns in ws rtr portal; do
    for pid in $(ip netns pids "$ns" 2>/dev/null); do kill "$pid" 2>/dev/null || true; done
    ip netns del "$ns" 2>/dev/null || true
  done
}

# Three hosts: a staff workstation, the router, and the research portal server.
for ns in ws rtr portal; do ip netns add "$ns"; ip -n "$ns" link set lo up; done

# Cables: ws0 <-> r30 (staff network), r40 <-> p0 (server network).
ip link add ws0 netns ws type veth peer name r30 netns rtr
ip link add r40 netns rtr type veth peer name p0 netns portal

# Router: one address on each network, forwarding on.
ip -n rtr addr add 10.20.30.1/24 dev r30
ip -n rtr addr add 10.20.40.1/24 dev r40
ip -n rtr link set r30 down
ip -n rtr link set r40 up
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1

# Workstation.
ip -n ws addr add 10.20.30.70/24 dev ws0
ip -n ws link set ws0 up
ip -n ws route add default via 10.20.30.254

# Portal server.
ip -n portal addr add 10.20.40.10/24 dev p0
ip -n portal link set p0 up

# The portal web service (a one-page site on TCP port 8080).
mkdir -p "$PORTAL_DIR"
printf '<h1>Northstar Research portal</h1>\n<p>Connection restored.</p>\n' > "$PORTAL_DIR/index.html"
ip netns exec portal nohup python3 -m http.server 8080 --bind 127.0.0.1 \
  --directory "$PORTAL_DIR" > /dev/null 2>&1 &

# Cleanup guard: when the lab shell (this script's parent) ends, stop every
# process left in the three hosts, so nothing keeps running after exit.
LAB_SHELL=$PPID
( trap '' HUP INT
  while kill -0 "$LAB_SHELL" 2>/dev/null; do sleep 2; done
  teardown ) > /dev/null 2>&1 &

sleep 1
echo "Setup complete. Staff report: \"portal.lab.test (10.20.40.10) won't load from my workstation.\""
SH
```

Now start the lab. Run this line from `~/m4lab/mission` (in a new terminal, `cd ~/m4lab/mission` first). It runs the script, then leaves you in a shell inside the lab:

**Linux**

```bash
# In a throwaway user, network and mount namespace with an empty /run, build the lab, then stay in a shell inside it (exec bash); type exit to leave
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash setup-mission-4.sh && exec bash'
```

Network namespaces normally need root, and this line gets around that safely. `unshare -r` starts a private user namespace where you're "root", but only inside it; outside, everything still runs as you, with no extra rights. `-n` and `-m` give it its own network and its own mounts, and the empty tmpfs on `/run` gives `ip netns` somewhere to keep the names `ws`, `rtr` and `portal` without touching your real `/run`. `exec bash` then swaps the command for an interactive shell inside the lab, the lab shell. Your prompt will probably show `root` there; every command in the tasks below runs in it.

The lab lasts until you type `exit` in the lab shell. Then the three hosts, their cables and the web server all disappear within a few seconds, so there's nothing to tear down. The folder `~/m4lab/mission` (the script and the portal's page) stays; delete it when you're done if you like. Running the unshare line again rebuilds the lab from scratch with all four faults back, so a reset undoes every fix you've made. Keep the lab shell open until you finish, and record each fix command as you go, so you can reapply them in one go if you have to start over.

The setup script runs the portal's small web server as the namespace's root. Outside the lab that's still only your own account, so it's harmless here, but a web service running as root is exactly what you'd flag on a real server ([Hardening Linux](../03_Linux_fundamentals/03-06_linux-hardening.md) (Lesson 3.6) covers why).

## Your tasks

Record each command and its real output in your notes as you go, with the time and your time zone. Your outputs will differ from the examples here in MAC addresses, timings, process numbers, port numbers, ping ids and TCP sequence numbers; everything else should match.

1. **Reproduce the problem.** From the workstation, try to load the portal: `ip netns exec ws curl -sS -m 5 http://10.20.40.10:8080/`. `-sS` hides curl's progress meter but still prints an error, and `-m 5` makes it give up after 5 seconds. Expect one line starting `curl:` with an error number in brackets. If you get the portal's page instead, the lab didn't build properly: type `exit` and run the unshare line again. Record the exact error. Write one sentence on what that error does and doesn't tell you.
2. **Check the bottom layers first.** On the workstation, check link state, addresses and routes with `ip -br link`, `ip -br addr` and `ip route`. Then ask the kernel which way it would send a packet to the portal with `ip route get 10.20.40.10`. Write down everything that looks wrong, but fix only one thing at a time. In `ip -br link`, the second column is the interface's real state, while `UP` inside the angle brackets only means it was switched on. A route marked `linkdown` uses an interface with no carrier, so nothing sent that way can arrive.
3. **Follow the cable.** If the workstation's interface reports `NO-CARRIER`, the problem may be at the other end of the cable. Check the router's interfaces with `ip netns exec rtr ip -br link`. Fix what you find, then confirm with `ip -br link` on both ends and a `ping -c 3` from the workstation to the router at 10.20.30.1.
4. **Check the first hop.** Compare the workstation's default gateway with the router's address on the staff network. Use `ip neigh` on the workstation to show the evidence: what state is the neighbor entry for the configured gateway in, and why? The last word of each line is the state: `REACHABLE` means a reply came back recently, `INCOMPLETE` means the kernel is still asking, and `FAILED` means it asked several times and got no answer. If there's no line for the gateway, nothing has needed it since the link came up: run `ip netns exec ws ping -c 2 10.20.40.10` and look again. If your evidence shows the gateway is wrong, fix the default route, then confirm with `ip route get 10.20.40.10`.
5. **Find where the packets stop.** Ping the portal from the workstation. If it fails, capture on the portal's interface while you ping again. Another terminal window can't see inside the lab, so run the capture in the background of the lab shell: `&` starts `tcpdump`, `CAP=$!` keeps its process number, and `kill "$CAP"` stops it once the ping is done. `;` runs the next command after the one before it finishes, `sleep 1` gives `tcpdump` a second to start, `-W 2` makes `ping` wait at most 2 seconds for each reply, and `wait "$CAP"` holds your prompt until `tcpdump` has printed its packet count. `-Z root` is needed inside the namespace: `tcpdump` normally switches to its own `tcpdump` user, and that account's user ID isn't mapped into the lab's user namespace, so the switch would fail.

    **Linux**

    ```bash
    # Capture ICMP on the portal's card in the background (&) and save its process ID in CAP
    ip netns exec portal tcpdump -Z root -nn -i p0 icmp & CAP=$!
    # Wait for the capture, ping the portal twice from ws (-W 2: wait 2 s each), then stop the capture
    sleep 1; ip netns exec ws ping -c 2 -W 2 10.20.40.10; sleep 1; kill "$CAP"; wait "$CAP"
    ```

    Decide from the capture whether requests reach the portal and whether replies leave it. Then explain *why*, using the portal's routing table and `ip route get 10.20.30.70` on the portal. Fix it so the portal knows how to reach the staff network, and prove it with a successful ping.
6. **Check the service.** If `ping` works but `curl` still fails, the problem has moved up the layers. Record the new `curl` error. On the portal, list listening TCP sockets with `ip netns exec portal ss -tlnp`. Capture one `curl` attempt the same way as in task 5, with `tcp port 8080` as the filter and the `curl` from task 1 in place of the ping, and explain the two packets you see:

    **Linux**

    ```bash
    # Capture TCP port 8080 on the portal's card in the background and save its process ID in CAP
    ip netns exec portal tcpdump -Z root -nn -i p0 tcp port 8080 & CAP=$!
    # Wait, fetch the page from ws (-sS quiet but show errors, -m 5 give up after 5 s), then stop the capture
    sleep 1; ip netns exec ws curl -sS -m 5 http://10.20.40.10:8080/; sleep 1; kill "$CAP"; wait "$CAP"
    ```

7. **Fix the service.** Find the web server's process. `ip netns pids portal` prints the process ID (PID) of every process in the portal host, one per line, and `ps -o pid,args -p <pid>` shows one process's full command line (`-o` picks the columns, `-p` the process). If you see more than one PID, a capture may still be running: the web server is the one whose command line contains `http.server`. Stop it with `kill <pid>`, then start it again bound to the portal's own address:

    **Linux**

    ```bash
    # Restart the portal's web server on its real address 10.20.40.10, in the background, surviving a hang-up (nohup), output thrown away
    ip netns exec portal nohup python3 -m http.server 8080 --bind 10.20.40.10 --directory ~/m4lab/mission/portal > /dev/null 2>&1 &
    ```

    `nohup` keeps the server running if the terminal hangs up, `> /dev/null 2>&1` throws away its output and error messages, `&` runs it in the background so you get your prompt back, `--bind` sets the address it listens on and `--directory` sets the folder it serves. Confirm with `ip netns exec portal ss -tln` that it now listens on `10.20.40.10:8080`. If it doesn't, run the same line without `nohup`, the redirection and the final `&` to see the error, press Ctrl+C, fix the cause and start it again as shown.
8. **Prove the whole path works.** From the workstation, run the `curl` from task 1 and show the portal's page. Then repeat your checks from tasks 2 to 6 and show that none of the original problems remain.
9. **Draw it.** Draw the three hosts, both networks, every interface name and address, and the default route on each host. Mark where each of the four faults was. A hand-drawn diagram photographed with your phone is fine.

Here are the key lines from a real run, so you can check you're on track. They aren't the answers; your notes must explain them. Write your own reading of each output before you compare it with these.

After task 2, the workstation looked like this:

```text
ws0@if2          DOWN           d6:05:12:ed:de:a4 <NO-CARRIER,BROADCAST,MULTICAST,UP> 
default via 10.20.30.254 dev ws0 linkdown 
10.20.30.0/24 dev ws0 proto kernel scope link src 10.20.30.70 linkdown 
```

During task 5, the capture on the portal showed only this:

```text
05:43:17.982326 IP 10.20.30.70 > 10.20.40.10: ICMP echo request, id 442, seq 1, length 64
05:43:19.007758 IP 10.20.30.70 > 10.20.40.10: ICMP echo request, id 442, seq 2, length 64
```

And during task 6:

```text
05:43:23.074138 IP 10.20.30.70.46806 > 10.20.40.10.8080: Flags [S], seq 3620295277, win 64240, options [mss 1460,sackOK,TS val 1379940552 ecr 0,nop,wscale 10], length 0
05:43:23.074145 IP 10.20.40.10.8080 > 10.20.30.70.46806: Flags [R.], seq 0, ack 3620295278, win 0, length 0
```

## What to hand in

Write these in the hand-in boxes that follow this list on the Mission page; the app saves them as you type, and **Save to course folder** writes them into your module folder in `My_Work` as `mission-04-hand-in.md`:

1. **A fault table** with one row per fault, in the order you found them. Each row names:
    - the layer
    - the host and interface
    - the symptom
    - the evidence (command and output)
    - the fix (exact command)
    - the proof it's fixed
2. **Your diagram** from task 9.
3. **Two evidence notes** in the seven-field format: one for the fault you found hardest to prove, and one proving the portal loads from the workstation.
4. **An answer to the IT lead's question**, in a short paragraph: "Why did ping start working before the portal did?"
5. **A three-sentence executive summary** for Northstar's IT lead: what was broken, what you changed, and how you know it's fixed.

**Portfolio record.** Not ready for GitHub? Keep your files in this Mission's folder in `My_Work` and go on; you can export all write-ups later. Reading online, where there is no `My_Work`? Keep them in a folder of your own.

The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. It makes the folder `module-04` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git, comes later.** You learn Git in *Git fundamentals* and commit Modules 1 to 8 together when you finish Module 8. Then copy your hand-in files to a folder named `module-04` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

- [ ] You found four faults, and each one is backed by real command output, not by what the setup script says.
- [ ] You fixed one thing at a time and re-tested after each fix.
- [ ] Your fault table lists the faults in the order you found them, bottom layer first, and each fix is the exact command you ran.
- [ ] Your capture evidence for task 5 says which direction packets were missing, not just that "ping failed."
- [ ] You can explain what the `[R.]` packet in task 6 means and why it ruled out a routing problem.
- [ ] The portal's web server listens on `10.20.40.10:8080`, not `127.0.0.1:8080`, and `curl` from the workstation returns the page.
- [ ] Your diagram shows every address and default route, with the four faults marked.
- [ ] You have two evidence notes with all seven fields, the answer to the IT lead's question and a three-sentence executive summary.
- [ ] Someone else could follow your evidence notes and reach the same conclusions.
- [ ] When you finished, you typed `exit` in the lab shell, and a few seconds later `pgrep -af http.server` in your normal terminal printed nothing: no lab process was left running.

Limits of this Mission: reading the setup script before you run it is the right habit, and it also shows all four faults. So this Mission grades your evidence, not discovery: a fault counts only when your notes show the output that proves it before the fix and the output that proves it's gone after. A fault table copied from the script, without that output, is not a pass.

## If your computer can't run a VM

You don't need a VM for this Mission: the WSL2 Ubuntu 24.04 terminal from Module 1 runs it. If you can't use WSL2 or a VM, try a GitHub Codespace ([Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7) describes it; it needs a free GitHub account and no payment card). First check that the lab line can work there: `unshare -rnm true && echo ok` should print `ok`. If it does, follow the Mission as written; if it doesn't, use the paper route below. Nobody has run this Mission in a Codespace. Save every output as you go. If you have to start the setup again, it rebuilds all four faults: reapply your recorded fixes in one go, then continue where you were. Record honestly that the environment was temporary.

If you can't use any Linux environment, use the real outputs in this Mission and in the Module 4 lessons as your supplied data. Do tasks 2 to 7 on paper: for each output, write what it shows, which fault it points to and the command you would run to fix it. Then write the fault table, the IT lead answer and the executive summary as above. In each evidence note, state under "What I don't know" that you analyzed recorded output and didn't run the fixes yourself.

---

[Module 4 overview](00_Module_overview.md)
