> Planning note: use Roadmap & portfolio → Plan your pace for the current activity-based schedule. Any older fixed-hour examples below are historical and are not added to that planner.

# Lab setup inside Mission Academy

Every mission keeps its study, questions, guided lab, setup links and evidence in this application. The Lab setup tab is a shared reference desk, not another course. Start from a mission's **Guided lab** tab to see its relevant tools.

## Choose your route

The original supplied-data exercises and browser simulations remain available without installing a full lab. Each mission now also has a connected hands-on route. Its displayed time and hardware figures are planning estimates, not vendor guarantees. Optional advanced tools may need considerably more memory/storage. Do not count both routes as required unless you want the extra practice. External workshops add to the original earlier fixed-hour plan.

1. Open the mission's Guided lab tab. Install only the listed requirements. The course's hypervisor is VirtualBox: every VM step in the lessons uses it, so you don't need VMware or a second hypervisor.
2. Read each tool's built-in setup guide, then use its official download/instructions links. These are routes to the publisher, not bundled installers. Review licensing, accounts and current prerequisites.
3. Complete the explicit verification check. A detected program is not proof that it runs, has the right version or is configured correctly.
4. Record versions, scope, expected results and recovery steps in the mission's built-in notebook.
5. Complete the activity and its two reasoning checkpoints. Save evidence using the notebook and Attach lab evidence panel.

## What the PC check does

Opening **Northstar Mission Academy.exe** refreshes a local report. It checks selected Windows installation registrations, PATH/standard executable locations, basic RAM/CPU/free-space information and reported firmware virtualization. It does not execute discovered tools, install software, inspect your documents, contact online accounts, scan networks or enumerate the contents of VMs. It does not request administrator elevation. No report is uploaded.

The report is stored in `App/Local/pc-readiness.json` with a companion JavaScript data file used by the offline page. It contains tool identifiers/statuses and capacity figures, not usernames, document paths, IP addresses or a complete software inventory. The distributable ZIP has an empty report so it does not carry your PC results to other users.

**Detected:** a registration or executable was found; run the guide's verification. **Not detected:** check the install route, or verify a custom/portable installation manually. **Verify inside lab:** the tool belongs in a guest or service environment that the host check cannot inspect. **Online resource:** account entitlement and access still need your verification. Reports can become stale; reopen the launcher after changes and choose Reload check results. If the folder is read-only, the check may not be able to save a report. The HTML entry alone cannot scan the PC.

## Build an isolated VM network

Use a VirtualBox **Internal Network** named `Northstar-Lab` for guest-to-guest exercises. NAT is useful temporarily for updates but is not full internet isolation. **Host-only includes your host**; use it only for exercises that explicitly need host administration. Do not use Bridged mode for vulnerable training environments.

For a simple two-VM lab, use `10.77.0.10/24` for client and `10.77.0.20/24` for server, with no gateway/DNS when internet access is intentionally disconnected. These are course-private examples: first check that the chosen lab subnet does not overlap a VPN or other network you use. Never apply these addresses to your physical Windows adapter.

On Ubuntu identify the virtual interface with `ip -br link`. Configure the guest interface using its installer/network settings, or use the following temporary commands in the **lab VM only**, substituting the actual interface name for LAB_IF:

```bash
ip -br addr
sudo ip link set LAB_IF up
sudo ip address add 10.77.0.10/24 dev LAB_IF
ip route
ping -c 3 10.77.0.20
```

Use `.20` on the server instead of `.10`; do not assign the same address twice. The temporary address is lost on reboot. If an address already exists, inspect it rather than repeatedly adding it. Use Ubuntu's documented Netplan settings for persistent configuration. Confirm NAT/bridged adapters are disconnected; `ip route` alone does not inspect the hypervisor's configuration.

For the firewall mission use the separate addressing plan in that mission. Download required packages before isolating a VM. Take a clean snapshot after installation/updates. Avoid shared folders and shared clipboard for analysis environments. Export evidence before restoring snapshots.

## Localhost is different on every machine

`127.0.0.1` inside a VM refers to that VM, not your Windows host. For localhost-bound web labs, use a browser inside the guest, or use a deliberately configured SSH tunnel over an authorized lab management connection:

```text
ssh -L 127.0.0.1:8080:127.0.0.1:8080 trainee@LAB_GUEST_IP
```

Replace the IP with the actual guest address. The guest needs SSH enabled and reachable from the client; this does not work magically through an internal-only network that excludes the host. With the tunnel running, open the corresponding localhost URL in the client browser. Close the tunnel after use. Do not solve connectivity by exposing a vulnerable web app to your LAN.

## Save work in the program

Open each mission's My workspace tab to enter results, write your explanation and attach evidence. Save draft and Submit for grading place your work in the mission automatically after you connect the course folder once. Setup checkboxes are self-reported; they are not assessment points.

For Packet Tracer, Wireshark and other external software, use that program's Save/Export first. Then choose the result in **Attach lab evidence**; the academy copies it into the matching mission folder. It preserves the original and refuses to overwrite an existing filename. Supported evidence includes `.pkt`, `.pka`, `.pcap`, `.pcapng`, images, text, JSON, CSV, YAML, XML, logs and PDFs, up to 50 MB per file. VM images, installers and executables are not evidence attachments. Rename a revised file before attaching it. Your binary evidence files are not included in browser progress JSON; back up the work folder too.

## Accounts and free access

Required paths avoid paid subscriptions. Online resources may require free accounts. Windows Server is a time-limited evaluation, and cloud credits have eligibility, expiry and spending constraints. Use the offline/browser alternative if those conditions do not fit. The software's free license does not pay for cloud resources it creates. Do not bypass license/expiration restrictions. No paid API key is required for the AI fixture route.

## Stop and recover

Stop lab HTTP servers, containers and tunnels. Remove only disposable resources you created for that named exercise; verify the VM/cluster/cloud context before cleanup. Keep original forensic evidence unchanged. Restore the VM snapshot only after saving your notes and exports. The course does not install programs, automatically configure networks or execute lab commands on your behalf.
