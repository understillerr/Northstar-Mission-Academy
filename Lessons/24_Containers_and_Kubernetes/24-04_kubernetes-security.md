# Lesson 24.4: Kubernetes policy and operations

Module 24: Containers and Kubernetes · about 195 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

On February 20, 2018, BleepingComputer reported what the cloud security firm RedLock had found inside Tesla's cloud environment. A Kubernetes administration console had no password. Inside it, a pod stored login credentials for part of Tesla's AWS environment. Attackers had used that access to run Monero mining software on Tesla's cloud resources, and RedLock said the storage they could reach appeared to hold telemetry data. The miners worked to stay hidden: a private mining pool behind Cloudflare, a non-standard port, and CPU use kept low. Tesla said it secured the server immediately, that the data came only from internally used engineering test cars, and that it found no sign customer privacy or vehicle safety was affected.

Several separate controls could each have changed that story: authentication on the console, keeping credentials out of the pod, network rules about what the cluster could reach, and logs that someone reviewed. Each is ordinary cluster operations, not exotic defense. This lesson covers the controls that sit around running workloads: what traffic is allowed, what is allowed to start, how secrets and images are trusted, and how you find out what happened and keep the cluster supported.

portal-export has a reviewed image, hardened run settings and a scoped service account. Before it joins the shared cluster, Pat Walsh (`pwalsh`) wants the cluster-level answers too.

## Before you start

- Complete [Kubernetes objects and access](24-03_kubernetes-basics.md) (Lesson 24.3); this lesson continues its manifests, RBAC findings and storyline.
- Recall [Hardening containers](24-02_container-hardening.md) (Lesson 24.2) (capabilities, seccomp, non-root), digests from [How containers isolate](24-01_container-isolation.md) (Lesson 24.1), secrets handling from [Managing keys and secrets](../09_Cryptography_and_PKI/09-06_key-management.md) (Lesson 9.6) and provenance from [Build and release integrity](../20_Secure_development_and_supply_chain/20-06_build-integrity.md) (Lesson 20.6).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3, PyYAML and the cryptography package (Ubuntu 24.04's `python3-yaml` and `python3-cryptography`). No cluster is used, and no block needs sudo. WSL2 Ubuntu 24.04 is the test system: every output below was confirmed there on November 13, 2026, on Ubuntu 24.04.5 LTS with kernel 6.18.58.1-microsoft-standard-WSL2, Python 3.12.3, PyYAML 6.0.1, cryptography 41.0.7 and cosign v3.1.4 (installed with the lines in the cosign example, which use curl: WSL2 Ubuntu has it, and an Ubuntu Desktop VM may not). PyPI has newer PyYAML and cryptography releases; the outputs come from Ubuntu's packaged versions. The lesson was first run on Kali Rolling.

Check the two Python packages with `python3 -c 'import yaml, cryptography'`. If it prints `ModuleNotFoundError`, every block that uses them stops with the same error, so install them first. This line changes the system, needs the internet and your sudo password, and is for WSL2 or the lab guest only:

**Linux**
```
# Install PyYAML and Python's cryptography package
sudo apt install python3-yaml python3-cryptography
```

Try it Part 6 alone needs one more thing: sigma-cli with its SQLite backend in `~/sigma-venv`, from [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4), which also taught testing a Sigma rule against positive and negative samples. If you built `~/sigma-venv` there, you have it. If not, these lines build it with the versions Part 6 was tested with on November 14, 2026 (sigma-cli 4.0.1, pySigma 2.1.0, pySigma-backend-sqlite 2.1.1, in WSL2 Ubuntu 24.04.5 with Python 3.12.3). The first line changes the system, asks for your sudo password and is for WSL2 or the lab guest only. The other two change only your home folder. All three need internet access. Without them, read Part 6's captured output.

**Linux**
```
# Install the Python venv module
sudo apt install python3-venv
# Make a virtual environment for the Sigma tools
python3 -m venv ~/sigma-venv
# Install the pinned Sigma tools into it
~/sigma-venv/bin/pip install sigma-cli==4.0.1 pysigma==2.1.0 pysigma-backend-sqlite==2.1.1
```

Everything here is made up and labeled FAKE, including the audit events, which are hand-written in the documented format. Each evaluator implements a stated subset of the Kubernetes documentation and is not Kubernetes.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Predict which pod-to-pod connections a set of NetworkPolicies allows, and write a default-deny policy with its exceptions.
- Check a Pod template against the Pod Security Standards and explain enforce and warn modes.
- Explain why a Kubernetes Secret is not encrypted by base64, and admit only signed images pinned by digest.
- Read Kubernetes audit events for suspicious access and check a cluster's versions against the support and skew policy.
- Write a small program that reviews NetworkPolicy manifests against given rules.

## Network and admission policy

### The problem

After the [Kubernetes objects and access](24-03_kubernetes-basics.md) (Lesson 24.3) review, portal-export's service account can no longer read Dana's (`dana`) secrets. But a compromised portal-export Pod can still open a network connection to `research-db` on port 5432 and try the password it found somewhere else. RBAC controls the Kubernetes API. It says nothing about traffic between Pods. And nothing yet stops the next deployment from coming back with `runAsUser: 0`.

### Network policies

A **network policy** is a Kubernetes object that selects Pods by label and lists the inbound and outbound traffic allowed for them. The documentation's starting point matters most: by default a Pod is non-isolated and accepts and sends all traffic. A Pod becomes isolated for ingress (or egress) only when some policy selects it with that policy type, and from then on only traffic a policy allows gets through. Policies never conflict: they are additive, and the allowed set is the union of all of them.

Rules match peers by Pod labels (`podSelector`), by namespace labels (`namespaceSelector`), or by address ranges (`ipBlock`), and can restrict ports.

Read the YAML dashes carefully. A `namespaceSelector` and a `podSelector` in ONE peer (one `-` item) must both match: only those Pods, in those namespaces. The same two selectors as two separate `-` items mean either one may match: every Pod in those namespaces, or those Pods in the policy's own namespace. One missing dash opens a rule wide.

An ingress rule with no `from` list matches every source, including traffic from outside the cluster, and a peer with an empty `namespaceSelector` (`{}`) matches every Pod in every namespace; reviewers treat both as open. Egress works the same way for outbound traffic, with one trap: a default-deny egress policy also blocks DNS, so the documentation says to add a policy that allows egress to the cluster's DNS service, or the Pods cannot even look up names.

There is an operational catch: a NetworkPolicy does nothing unless the cluster's network plugin enforces it. The network plugin is the add-on, usually one that follows the Container Network Interface (CNI) standard, that gives each Pod its address and carries its traffic; Kubernetes stores the NetworkPolicy object but leaves enforcing it to that plugin. The documentation says plainly that creating one without a controller that implements it has no effect. A review checks that the plugin enforces policies, not only that the objects exist.

### Worked example: default deny for research

Dana wrote two policies for the `research` namespace. `default-deny-ingress` selects every Pod (an empty selector) and allows nothing, which isolates them all. `api-from-portal` then allows Pods in namespaces labeled `team: portal` to reach `research-api` on 8443. `netpol.py` evaluates a stated subset of the rules over every pod pair, first without policies and then with them. `itertools.permutations(pods, 2)` gives every ordered pair of two different Pods, and a connection counts as allowed only if the source may send it (egress) and the destination may receive it (ingress), as in a real cluster. Two shortcuts differ from Kubernetes. When a policy leaves out `policyTypes`, the script assumes Ingress only, while Kubernetes also adds Egress if the policy has egress rules; Dana's policies set `policyTypes`, so this run is not affected. And it checks only the Pod pairs in `cluster.yaml`, so traffic from outside the cluster and DNS are not modeled.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Make the lab folder ~/m24lab/policy if it is not there yet, then work in it
mkdir -p ~/m24lab/policy && cd ~/m24lab/policy
# Write cluster.yaml: FAKE namespaces and pods on the shared cluster
cat > cluster.yaml <<'EOF'
# FAKE pods and namespaces on the shared cluster (teaching data)
namespaces: {portal: {team: portal}, research: {team: research}}
pods:
  - {ns: portal, name: portal-export, labels: {app: portal-export}}
  - {ns: portal, name: portal-web, labels: {app: portal-web}}
  - {ns: research, name: research-api, labels: {app: research-api}, ports: [8443]}
  - {ns: research, name: research-db, labels: {app: research-db}, ports: [5432]}
EOF
# Write dana's FAKE NetworkPolicies for the research namespace
cat > netpol-research.yaml <<'EOF'
# dana's FAKE policies for the research namespace (teaching data)
kind: NetworkPolicy
metadata: {namespace: research, name: default-deny-ingress}
spec:
  podSelector: {}
  policyTypes: [Ingress]
---
kind: NetworkPolicy
metadata: {namespace: research, name: api-from-portal}
spec:
  podSelector: {matchLabels: {app: research-api}}
  policyTypes: [Ingress]
  ingress:
  - from: [{namespaceSelector: {matchLabels: {team: portal}}}]
    ports: [{port: 8443}]
EOF
# Write netpol.py: an offline teaching evaluator for a subset of Kubernetes NetworkPolicy that prints which pod-to-pod connections are allowed
cat > netpol.py <<'EOF'
"""Offline teaching evaluator for a SUBSET of Kubernetes NetworkPolicy: a pod is non-isolated for a
direction until a policy selects it with that policy type; then only traffic some policy allows is
allowed (policies are additive). Peers: podSelector (in the policy's namespace), namespaceSelector,
or both in one peer; ports by number. Not covered: ipBlock, endPort, named ports, matchExpressions.
Enforcement in a real cluster depends on the network plugin. Usage: netpol.py CLUSTER [POLICY...]"""
import itertools, sys, yaml
c = yaml.safe_load(open(sys.argv[1]))
pols = [d for f in sys.argv[2:] for d in yaml.safe_load_all(open(f)) if d]
def sel(s, labels): return all(labels.get(k) == v for k, v in (s or {}).get('matchLabels', {}).items())
def peer_ok(peer, pol_ns, pod):
    ns_sel, pod_sel = peer.get('namespaceSelector'), peer.get('podSelector')
    if ns_sel is not None and not sel(ns_sel, c['namespaces'][pod['ns']]): return False
    if ns_sel is None and pod['ns'] != pol_ns: return False
    return pod_sel is None or sel(pod_sel, pod['labels'])
def allowed(direction, pod, other, port):
    key, peers_key = ('ingress', 'from') if direction == 'Ingress' else ('egress', 'to')
    mine = [p for p in pols if p['metadata']['namespace'] == pod['ns'] and sel(p['spec']['podSelector'], pod['labels'])
            and direction in p['spec'].get('policyTypes', ['Ingress'])]
    if not mine: return True
    for p in mine:
        for r in p['spec'].get(key, []):
            if r.get('ports') and port not in [x['port'] for x in r['ports']]: continue
            if not r.get(peers_key) or any(peer_ok(x, p['metadata']['namespace'], other) for x in r[peers_key]): return True
    return False
pods = c['pods']
for src, dst in itertools.permutations(pods, 2):
    for port in dst.get('ports', []):
        ok = allowed('Egress', src, dst, port) and allowed('Ingress', dst, src, port)
        print('%-22s -> %-20s %-5d %s' % (src['ns'] + '/' + src['name'], dst['ns'] + '/' + dst['name'], port, 'allowed' if ok else 'blocked'))
EOF
# Print a heading
echo "--- no policies"
# Evaluate the cluster with no policies
python3 netpol.py cluster.yaml
# Print a heading
echo "--- with dana's research policies"
# Evaluate it with dana's policies
python3 netpol.py cluster.yaml netpol-research.yaml
)
```
```text
--- no policies
portal/portal-export   -> research/research-api 8443  allowed
portal/portal-export   -> research/research-db 5432  allowed
portal/portal-web      -> research/research-api 8443  allowed
portal/portal-web      -> research/research-db 5432  allowed
research/research-api  -> research/research-db 5432  allowed
research/research-db   -> research/research-api 8443  allowed
--- with dana's research policies
portal/portal-export   -> research/research-api 8443  allowed
portal/portal-export   -> research/research-db 5432  blocked
portal/portal-web      -> research/research-api 8443  allowed
portal/portal-web      -> research/research-db 5432  blocked
research/research-api  -> research/research-db 5432  blocked
research/research-db   -> research/research-api 8443  blocked
```

Without policies every connection was allowed, including portal Pods straight to the research database. With Dana's policies, the portal Pods can reach only the API, which is the point. The last two lines are a lesson of their own: default deny also blocked `research-api` from its own database. That is correct behavior and a common rollout surprise. Default deny means writing every allowed path, including the ones inside your own namespace. You will write that rule in Try it.

### Admission control and Pod Security Standards

An **admission controller** is code in the API server that sees a request after authentication and authorization and before the object is stored, and can change it or reject it. Admission only runs on requests that create, change or delete objects (and connect requests, such as a connection to a Pod through the API server's proxy); it never sees reads. That is why it is the place to enforce rules about what is allowed to run.

**Pod Security Standards** are three documented security profiles for Pods: Privileged (unrestricted), Baseline (minimally restrictive, prevents known privilege escalations, allows the default Pod configuration) and Restricted (heavily restricted, following current Pod hardening practice). Baseline forbids, among other things, privileged containers, sharing the host's network, PID or IPC namespaces, hostPath volumes, adding capabilities beyond a short allowed list, and a seccomp profile set to Unconfined. Restricted adds that containers must run as non-root and not as uid 0, must set `allowPrivilegeEscalation: false` (the Kubernetes name for no new privileges), must use the RuntimeDefault or a Localhost seccomp profile, must drop ALL capabilities, adding back at most NET_BIND_SERVICE, and may use only a short list of volume types (configMap, csi, downwardAPI, emptyDir, ephemeral, persistentVolumeClaim, projected and secret). These are the 24.2 lessons, written as cluster policy.

Pod Security Admission, a built-in admission controller, applies a profile per namespace through labels of the form `pod-security.kubernetes.io/<mode>: <level>`. In `enforce` mode violating Pods are rejected; in `warn` mode the user gets a warning but the Pod is allowed; in `audit` mode the violation is recorded in the audit log. Warn and audit also check workload objects such as Deployments, so you hear about problems early, but enforce applies only to the Pods themselves: a Deployment that breaks the enforced level is still stored, and the Pods it asks for are refused when its controller tries to create them. An optional second label per mode, `pod-security.kubernetes.io/<mode>-version`, pins the checks to the version shipped with one Kubernetes minor release, or to `latest`.

### Worked example: admit or reject

The `portal` namespace is labeled `enforce: baseline` and `warn: restricted`, a common way to tighten a namespace gradually. `pss.py` checks a stated subset of both profiles against three versions of the Deployment and acts like Pod Security Admission for those two modes. Its docstring lists what it checks. It skips host ports, AppArmor, SELinux, the /proc mount type, sysctls, the host field in probes, Windows HostProcess, Restricted's volume-type list, and init and ephemeral containers, so a real cluster can refuse a Pod that `pss.py` admits. Its `REJECTED pods` line stands for the refused Pods; the Deployment object itself would be stored, as above. The `mk` shell function writes each Deployment from one template: its heredoc marker `EOF` has no quotes, so the shell fills in `$1`, `$2` and `$3` (file name, Deployment name and security context) as it writes. `|| echo "  (exit $?)"` prints the exit status when `pss.py` exits with 1, instead of stopping the block.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/policy
# Write pss.py: checks a Deployment's Pod template against a subset of the Pod Security Standards, then acts like Pod Security Admission for the namespace's enforce and warn labels
cat > pss.py <<'EOF'
"""Check a Deployment's Pod template against a SUBSET of the Pod Security Standards, then act like
Pod Security Admission for the namespace's enforce/warn labels. Baseline subset: privileged,
hostNetwork/hostPID/hostIPC, hostPath volumes, added capabilities outside the baseline list, seccomp
Unconfined. Restricted adds: allowPrivilegeEscalation false, runAsNonRoot true, runAsUser not 0,
seccomp RuntimeDefault or Localhost, drop ALL and add only NET_BIND_SERVICE.
Usage: pss.py NAMESPACE-LABELS DEPLOYMENT"""
import sys, yaml
BASE_CAPS = {'AUDIT_WRITE', 'CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'FSETID', 'KILL', 'MKNOD', 'NET_BIND_SERVICE',
             'SETFCAP', 'SETGID', 'SETPCAP', 'SETUID', 'SYS_CHROOT'}
labels = yaml.safe_load(open(sys.argv[1]))
dep = yaml.safe_load(open(sys.argv[2]))
pod = dep['spec']['template']['spec']
psc = pod.get('securityContext', {})
def check(level):
    bad = []
    for k in ('hostNetwork', 'hostPID', 'hostIPC'):
        if pod.get(k): bad.append(k + '=true')
    if any('hostPath' in v for v in pod.get('volumes', [])): bad.append('hostPath volume')
    for ctr in pod['containers']:
        sc = ctr.get('securityContext', {})
        n, caps = ctr['name'], sc.get('capabilities', {})
        seccomp = sc.get('seccompProfile', psc.get('seccompProfile', {})).get('type')
        if sc.get('privileged'): bad.append(n + ': privileged')
        for cap in caps.get('add', []):
            if cap not in BASE_CAPS: bad.append(n + ': adds ' + cap)
        if seccomp == 'Unconfined': bad.append(n + ': seccomp Unconfined')
        if level == 'restricted':
            if sc.get('allowPrivilegeEscalation') is not False: bad.append(n + ': allowPrivilegeEscalation not false')
            if not sc.get('runAsNonRoot', psc.get('runAsNonRoot')): bad.append(n + ': runAsNonRoot not true')
            if sc.get('runAsUser', psc.get('runAsUser')) == 0: bad.append(n + ': runAsUser 0')
            if seccomp not in ('RuntimeDefault', 'Localhost'): bad.append(n + ': seccomp not RuntimeDefault/Localhost')
            if 'ALL' not in caps.get('drop', []): bad.append(n + ': capabilities not dropping ALL')
            for cap in caps.get('add', []):
                if cap != 'NET_BIND_SERVICE' and cap in BASE_CAPS: bad.append(n + ': adds ' + cap)
    return bad
name = dep['metadata']['name']
for mode in ('warn', 'enforce'):
    level = labels.get('pod-security.kubernetes.io/' + mode)
    if not level or level == 'privileged':
        continue
    bad = check(level)
    if bad and mode == 'warn':
        print('%s: Warning: would violate PodSecurity "%s": %s' % (name, level, '; '.join(bad)))
    if bad and mode == 'enforce':
        print('%s: REJECTED pods by enforce=%s: %s' % (name, level, '; '.join(bad)))
        sys.exit(1)
print('%s: pods admitted (enforce=%s)' % (name, labels.get('pod-security.kubernetes.io/enforce', 'none')))
EOF
# Write the portal namespace's labels: enforce baseline, warn restricted
cat > ns-portal.yaml <<'EOF'
pod-security.kubernetes.io/enforce: baseline
pod-security.kubernetes.io/warn: restricted
EOF
# Define mk FILE NAME CONTEXT: write a Deployment in portal named NAME with the given securityContext (unquoted EOF, so $1 to $3 are filled in)
mk() { cat > $1 <<EOF
kind: Deployment
metadata: {namespace: portal, name: $2}
spec:
  template:
    spec:
      containers:
      - name: export
        image: registry.lab.test/portal/portal-export@sha256:736cdf5103d1EXAMPLE
        securityContext: $3
EOF
}
# jdoe's version: runs as root, adds NET_ADMIN, seccomp Unconfined
mk dep-jdoe.yaml portal-export-jdoe '{runAsUser: 0, capabilities: {add: [NET_ADMIN]}, seccompProfile: {type: Unconfined}}'
# A version with an empty securityContext
mk dep-plain.yaml portal-export-plain '{}'
# The fixed version: non-root user 10001, no privilege escalation, all capabilities dropped, RuntimeDefault seccomp, read-only root filesystem
mk dep-fixed.yaml portal-export-fixed '{runAsNonRoot: true, runAsUser: 10001, allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}, seccompProfile: {type: RuntimeDefault}, readOnlyRootFilesystem: true}'
# Check each version against the namespace's labels; if pss.py exits nonzero, print the exit status
for d in dep-jdoe dep-plain dep-fixed; do python3 pss.py ns-portal.yaml $d.yaml || echo "  (exit $?)"; done
)
```
```text
portal-export-jdoe: Warning: would violate PodSecurity "restricted": export: adds NET_ADMIN; export: seccomp Unconfined; export: allowPrivilegeEscalation not false; export: runAsNonRoot not true; export: runAsUser 0; export: seccomp not RuntimeDefault/Localhost; export: capabilities not dropping ALL
portal-export-jdoe: REJECTED pods by enforce=baseline: export: adds NET_ADMIN; export: seccomp Unconfined
  (exit 1)
portal-export-plain: Warning: would violate PodSecurity "restricted": export: allowPrivilegeEscalation not false; export: runAsNonRoot not true; export: seccomp not RuntimeDefault/Localhost; export: capabilities not dropping ALL
portal-export-plain: pods admitted (enforce=baseline)
portal-export-fixed: pods admitted (enforce=baseline)
```

Joe Doe's (`jdoe`) version violated baseline itself, through the NET_ADMIN capability and the Unconfined seccomp profile, so its Pods are rejected; the warning also lists everything restricted would add. The plain version, with no security settings at all, passes baseline and is admitted, with a warning that it would fail restricted. The fixed version passes both silently. Once every workload in the namespace is clean, the namespace can move to `enforce: restricted`.

The picture puts the two worked examples' results side by side: what admission lets start, and what the network policies let connect.

![The cluster-level gates from the lesson's worked examples. API requests: after authentication and RBAC, Pod Security Admission checks the portal namespace's labels, enforce baseline and warn restricted. Joe's Deployment, which adds NET_ADMIN and sets seccomp Unconfined, has its Pods rejected by baseline; the plain Deployment is admitted with a warning that it would fail restricted; the fixed one is admitted silently. Pod traffic: NetworkPolicy, enforced only by a network plugin that supports it. With Dana's default-deny-ingress and api-from-portal policies in research, the portal Pods reach research-api on 8443 but not research-db on 5432, and research-api is blocked from research-db too, because default deny isolates every Pod in the namespace](assets/24-04-gates.svg)

### Check your understanding

1. Dana's policies blocked `research-api` from `research-db`. Explain why, using the documented rule for when a Pod becomes isolated.
2. Your teammate wrote network policies for every namespace and is baffled that blocked traffic still flows. Explain what is most likely missing from the cluster.
3. A colleague expected the plain Deployment to be rejected, but it was admitted with a warning. Explain why.

## Secrets, images and provenance

### The problem

portal-export needs its database password and must run exactly the image Jordan Lee (`jlee`) reviewed. Joe's manifests put the password in a Kubernetes Secret and say "it's encrypted, it's a Secret." The image reference is pinned by digest now, but nothing checks who produced that digest.

### Kubernetes Secrets are not encrypted by default

A Kubernetes Secret object holds sensitive values, such as a password, under `data`, encoded in base64. The documentation's warning is direct: Secrets are stored unencrypted in the API server's backing store (etcd) by default, so anyone with API access or access to etcd can read or change them, and anyone allowed to create a Pod in a namespace can use that to read any Secret in that namespace. It also says of base64 that it is obscured but not secret.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/policy
# Write a FAKE Secret for portal-export
cat > secret.yaml <<'EOF'
# FAKE Secret for portal-export (teaching data)
apiVersion: v1
kind: Secret
metadata: {namespace: portal, name: portal-db}
type: Opaque
data:
  password: RkFLRS1wb3J0YWwtZGItcGFzcy0wMDAw
EOF
# Show the password line as stored
grep 'password:' secret.yaml
# Take the value (second field) and decode it from base64: encoding, not encryption
grep 'password:' secret.yaml | awk '{print $2}' | base64 -d; echo
)
```
```text
  password: RkFLRS1wb3J0YWwtZGItcGFzcy0wMDAw
FAKE-portal-db-pass-0000
```

One command turned the "encrypted" value back into the FAKE password. The documentation's recommended steps are the ones from Module 9: turn on encryption at rest for Secrets in the API server's storage ([Managing keys and secrets](../09_Cryptography_and_PKI/09-06_key-management.md) (Lesson 9.6) covers key handling), grant RBAC access to Secrets narrowly (24.3's `resourceNames` rule), limit which containers get each Secret, and consider an external secret store so the cluster holds a reference instead of the value. Never commit a Secret manifest with real values to a repository. Encryption at rest is not a field in a manifest. The API server reads an EncryptionConfiguration file named by its `--encryption-provider-config` flag, which lists providers such as `kms` v2 (the documentation's suggestion when you use an external key management service), `secretbox`, `aesgcm` and `aescbc`. Without that file the default provider is `identity`, which the documentation says does not encrypt stored data at all.

### Signed images

A digest pins one exact image, but it does not say who built it. An **image signature** is a digital signature over an image's manifest digest, made with a key that belongs to a trusted build system, so a cluster can check both that the image is unchanged and that it came from that builder before running it. This is [Build and release integrity](../20_Secure_development_and_supply_chain/20-06_build-integrity.md) (Lesson 20.6) applied at the cluster's door: an admission step refuses images that are not pinned by digest or not signed by a trusted key. Real deployments typically use tools such as Sigstore's cosign together with a policy controller; this lesson first uses a small Ed25519 model with the cryptography package, then repeats the check with cosign itself.

### Worked example: admit only signed digests

`sign.py` signs a manifest digest with Ed25519 and, in `admit` mode, accepts an image only if it is pinned by digest and carries a valid signature from a key in `trusted.json`. The CI key is derived from a fixed FAKE seed so the output is reproducible; a real key is random and kept in a key management system. It is not cosign: there is no transparency log, certificate or registry storage.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/policy
# Write sign.py: a teaching model of image signing with Ed25519 (keygen, sign a digest, admit only images whose digest a trusted key signed); not cosign
cat > sign.py <<'EOF'
"""Teaching model of image signing: sign an image manifest digest with Ed25519 and verify it before
admission. NOT cosign or Sigstore: no transparency log, no certificates, no registry storage.
The key is derived from a fixed FAKE seed so the output is reproducible; never do that for real."""
import hashlib, json, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
def key(seed): return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed.encode()).digest())
def pub_hex(k): return k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
cmd = sys.argv[1]
if cmd == 'keygen':
    print(pub_hex(key(sys.argv[2])))
elif cmd == 'sign':
    print(key(sys.argv[2]).sign(sys.argv[3].encode()).hex())
elif cmd == 'admit':
    trusted = json.load(open(sys.argv[2]))
    sigs = json.load(open(sys.argv[3]))
    image = sys.argv[4]
    if '@sha256:' not in image:
        print('REJECT %s: not pinned by digest' % image); sys.exit(1)
    digest = image.split('@', 1)[1]
    for who, pk in trusted.items():
        for s in sigs.get(digest, []):
            try:
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk)).verify(bytes.fromhex(s), digest.encode())
                print('ADMIT %s: signed by %s' % (image.split('@')[0] + '@' + digest[:19] + '...', who)); sys.exit(0)
            except Exception:
                pass
    print('REJECT %s: no valid signature from a trusted key' % (image.split('@')[0] + '@' + digest[:19] + '...')); sys.exit(1)
EOF
# Keep the SHA-256 digest of a fake manifest in D
D=sha256:$(printf 'FAKE manifest for portal-export 1.4.0\n' | sha256sum | cut -d' ' -f1)
# Write trusted.json: the CI key's public key, made from a FAKE seed
echo "{\"ci-release\": \"$(python3 sign.py keygen FAKE-northstar-ci-seed)\"}" > trusted.json
# Write signatures.json: the CI key's signature over that digest
echo "{\"$D\": [\"$(python3 sign.py sign FAKE-northstar-ci-seed $D)\"]}" > signatures.json
# Print the first 16 characters of the trusted public key
echo "trusted key ci-release: $(python3 -c "import json; print(json.load(open('trusted.json'))['ci-release'][:16])")..."
# Keep the image name in R
R=registry.lab.test/portal/portal-export
# Ask admission about the image by tag (|| true: a refusal must not stop the block)
python3 sign.py admit trusted.json signatures.json $R:1.4.0 || true
# Ask about it by the signed digest
python3 sign.py admit trusted.json signatures.json $R@$D || true
# Keep the digest of a rebuilt manifest in OTHER
OTHER=sha256:$(printf 'FAKE manifest for portal-export 1.4.0 rebuilt\n' | sha256sum | cut -d' ' -f1)
# Ask about the rebuild, which nobody signed
python3 sign.py admit trusted.json signatures.json $R@$OTHER || true
)
```
```text
trusted key ci-release: 66005104c914ec9a...
REJECT registry.lab.test/portal/portal-export:1.4.0: not pinned by digest
ADMIT registry.lab.test/portal/portal-export@sha256:63fc6b36c05d...: signed by ci-release
REJECT registry.lab.test/portal/portal-export@sha256:1937669c2e1e...: no valid signature from a trusted key
```

The tag was refused before any signature check: a tag can move, so there is nothing stable to verify. The digest that the CI key signed was admitted. A different digest, a rebuild nobody signed, was refused, even though it has the same image name. Combined with 24.1's lesson, the cluster now runs only what it can name exactly and attribute to the release pipeline.

### Worked example: the same check with cosign

The cosign program is the Sigstore project's signing tool. By default it uploads a record of each signature to Rekor, the project's public transparency log, which anyone can read and which only grows. That is right for a real release and wrong for a lab: never put practice signatures in a public log. Two choices keep this block on your machine: a local key pair, and a signing config that names no log and no timestamp service. Ubuntu 24.04 has no cosign package (Ubuntu's archive has one only from 26.04 on: 2.6.2 in 26.04, 3.1.1 in 26.10), so install the release binary once, in your home folder. These commands change only your home folder, need no sudo, and download about 146 MB from GitHub once:

**Linux**
```
# Make a folder for programs and one for the download
mkdir -p ~/.local/bin ~/m24lab/cosign-dl && cd ~/m24lab/cosign-dl
# Download cosign
curl -fsSLO https://github.com/sigstore/cosign/releases/download/v3.1.4/cosign-linux-amd64
# Download the project's list of checksums
curl -fsSLO https://github.com/sigstore/cosign/releases/download/v3.1.4/cosign_checksums.txt
# Check the download against its line in that list
grep ' cosign-linux-amd64$' cosign_checksums.txt | sha256sum -c -
# Copy it to your programs folder and make it runnable
install -m 0755 cosign-linux-amd64 ~/.local/bin/cosign
# Print the version, which proves it runs
~/.local/bin/cosign version 2>&1 | grep GitVersion
```

The checksum command must print `cosign-linux-amd64: OK` and the last one `GitVersion:    v3.1.4`. The checksum file comes from the same release page as the program, so it catches a damaged download, not a tampered release. The stronger check is the release's own signature: each binary has a Sigstore bundle beside it on the release page (`cosign-linux-amd64.sigstore.json`), and Sigstore's installation page, under "Verifying Cosign Releases", shows how to check it with `cosign verify-blob` against the identity the project signs with. This lab does not run that check, because Sigstore's steps fetch the project's signing key and trusted root from Sigstore's TUF repository over the network. When this lesson was last tested, on November 13, 2026, these lines installed v3.1.4, still the latest release that day: the program was 145,688,404 bytes with SHA-256 `424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa`. On an ARM computer, replace `cosign-linux-amd64` with `cosign-linux-arm64` in the download, checksum and `install` commands. Without internet access, skip the install: the next block then prints `cosign is not installed: ...` and stops cleanly, and nothing later in the lesson needs cosign.

The block signs the same FAKE manifest text whose digest `sign.py` admitted. The key passphrase is a FAKE value passed in `COSIGN_PASSWORD`; a real one never sits in a script. The keys are random, so your key and signature bytes differ from run to run while the lines below stay the same.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages stay in English on every machine, and put ~/.local/bin (where cosign was installed) first in PATH
export LC_ALL=C PATH="$HOME/.local/bin:$PATH"
# Work in the lab folder
cd ~/m24lab/policy
# If cosign is not installed, say so and end the block without an error
command -v cosign > /dev/null || { echo "cosign is not installed: run the install lines above, then run this block again"; exit 0; }
# Start from an empty cosign-lab folder and work in it
rm -rf cosign-lab && mkdir cosign-lab && cd cosign-lab
# Give cosign the FAKE key passphrase, so it does not ask
export COSIGN_PASSWORD=FAKE-lab-passphrase
# Write the reviewed fake manifest
printf 'FAKE manifest for portal-export 1.4.0\n' > manifest.json
# Write a rebuilt fake manifest
printf 'FAKE manifest for portal-export 1.4.0 rebuilt\n' > rebuilt.json
# Make the CI key pair: cosign.key (private, encrypted with the passphrase) and cosign.pub
cosign generate-key-pair 2>&1
# Make a second key pair in the folder other, output hidden
mkdir other && (cd other && cosign generate-key-pair > /dev/null 2>&1)
# Print a heading
echo "--- a signing config that names no transparency log and no timestamp service"
# Write a signing config with no transparency log and no timestamp service, and show it
cosign signing-config create --out offline.json && cat offline.json && echo
# Print a heading
echo "--- sign the reviewed manifest with the CI key"
# Sign manifest.json with the CI key using that config, without asking for confirmation (--yes), and save the signature bundle
cosign sign-blob --yes --key cosign.key --signing-config offline.json --bundle manifest.sigstore.json manifest.json 2>&1
# Print the first 12 hex characters of the digest recorded in the bundle
python3 -c "import base64, json; b = json.load(open('manifest.sigstore.json')); print('digest in the bundle: sha256:' + base64.b64decode(b['messageSignature']['messageDigest']['digest']).hex()[:12] + '...')"
# Print the same for the file itself, to compare
echo "digest of the file:   sha256:$(sha256sum manifest.json | cut -c1-12)..."
# Print a heading
echo "--- 1. the reviewed manifest, the CI public key"
# Verify the reviewed manifest with the CI public key, not looking for a transparency log entry (none was made)
cosign verify-blob --key cosign.pub --insecure-ignore-tlog=true --bundle manifest.sigstore.json manifest.json 2>&1 || true
# Print a heading
echo "--- 2. a rebuild nobody signed, the same signature"
# Verify the rebuild with the same bundle and show only the Error line
cosign verify-blob --key cosign.pub --insecure-ignore-tlog=true --bundle manifest.sigstore.json rebuilt.json 2>&1 | grep '^Error' || true
# Print a heading
echo "--- 3. the reviewed manifest, a key that is not the CI key"
# Verify the reviewed manifest with the other public key and show only the Error line
cosign verify-blob --key other/cosign.pub --insecure-ignore-tlog=true --bundle manifest.sigstore.json manifest.json 2>&1 | grep '^Error' || true
)
```
```text
Private key written to cosign.key
Public key written to cosign.pub
--- a signing config that names no transparency log and no timestamp service
{"mediaType":"application/vnd.dev.sigstore.signingconfig.v0.2+json", "rekorTlogConfig":{}, "tsaConfig":{}}
--- sign the reviewed manifest with the CI key
Using payload from: manifest.json
Signing artifact...
Wrote bundle to file manifest.sigstore.json
digest in the bundle: sha256:63fc6b36c05d...
digest of the file:   sha256:63fc6b36c05d...
--- 1. the reviewed manifest, the CI public key
WARNING: Skipping tlog verification is an insecure practice that lacks transparency and auditability verification for the blob.
Verified OK
--- 2. a rebuild nobody signed, the same signature
Error: failed to verify signature: could not verify message: invalid signature when validating ASN.1 encoded signature
--- 3. the reviewed manifest, a key that is not the CI key
Error: failed to verify signature: could not verify message: invalid signature when validating ASN.1 encoded signature
```

cosign wrote an encrypted private key and a public key, then a bundle: a small JSON file that holds the signature and the digest it covers. That digest is the manifest's sha256, the same `63fc6b36c05d...` that `sign.py` admitted. Check 1 passed with the CI public key. The warning is cosign being honest about this lab: `--insecure-ignore-tlog=true` tells it not to look for a transparency log entry, and none exists because none was made. In production you leave the log on, and the entry is what lets other people audit what your key signed.

Checks 2 and 3 failed with the same error: a rebuild under the reviewed signature, and the reviewed manifest under a stranger's key. A signature ties one digest to one key, and cosign is as strict about both as the model was. What cosign does not do by itself is stop anything from running. In a cluster, a policy controller makes this check at admission and rejects the Pod.

Many real releases skip long-lived keys altogether. In keyless signing the signer logs in with an OIDC identity ([Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5)), Sigstore's certificate authority Fulcio issues a short-lived certificate that binds a fresh key to that identity, and the signing event is recorded in Rekor. A verifier then checks the certificate's identity and its OIDC issuer, with `--certificate-identity` and `--certificate-oidc-issuer`, instead of a public key it holds. This lab stays with a local key because keyless signing always writes to the public log.

### Check your understanding

4. A teammate says the `portal-db` Secret is safe because "the value is encoded." What two things did the Kubernetes documentation say about who can read it by default?
5. A developer asks why `sign.py` refuses `portal-export:1.4.0` without even looking for a signature. Explain the reason.

## Auditing, runtime visibility and upgrades

### The problem

If 24.3's stolen-token attack had happened, how would anyone know? And the cluster portal-export is joining: is it still a version that gets security fixes? Both questions are already pressing. A copy of portal-export has been running on the shared cluster since December 15, before Pat approved anything, as the log below shows.

### Kubernetes audit logs

A **Kubernetes audit log** is the API server's chronological record of the requests it handled: who made each request, what they did, to which object, from where, and the result. The documentation lists four levels per rule: None, Metadata (requester, time, resource and verb, no bodies), Request and RequestResponse. The log backend writes events as JSON lines. Each event in the `audit.k8s.io/v1` format carries fields such as `user`, `verb`, `objectRef` (resource, namespace, name), `sourceIPs`, `responseStatus` and timestamps. Logging Secret requests at Metadata level records the access without copying the secret value into the log. One request can produce an event at several stages: RequestReceived (as soon as the request arrives), ResponseStarted (only for long-running requests such as watches), ResponseComplete (the response is finished) and Panic. The events here are all ResponseComplete, the stage that carries the response code.

This log is off until somebody turns it on. The API server needs an audit policy file, set with the flag `--audit-policy-file`, and a place to write to. Without that flag it records nothing and doesn't complain. So ask four questions before you trust an empty log: is there a policy, which level does it give Secrets, where do the events go, and does a request you make yourself show up there?

### Worked example: read the audit events

`audit.jsonl` holds six hand-written events in that format, a short night on the shared cluster. This night and the one in Try it are practice records. They play out 24.3's attack so you can follow it in a log. They aren't part of the November portal case, and nobody at Northstar found them in December. Only the first event belongs to the course's own story: Joe did start a copy of portal-export on December 15, and Mission 24 comes back to it. The sample in the next example that names `jdoe-debug` belongs to it too.

`auditq.py` prints one line per event and flags requests worth a second look, whatever the answer was:

- `SECRET`: any request for Secrets. `ALL-NAMESPACES` is added when it asks for the Secrets of the whole cluster at once.
- `CROSS-NAMESPACE`: a service account touching a namespace other than its own.
- `EXEC`: a command started inside a running Pod. `TOKEN`: a token made for a service account.
- `WORKLOAD`: a Pod, or an object that makes Pods, created or changed. `BINDING`: a role binding created or changed.
- `UNAUTHENTICATED`: a request from an anonymous client (group `system:unauthenticated`).

A flag says "look here", not "attack". A real log holds more than one event per request, so filter it to ResponseComplete first, and treat the script as a reading aid.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/policy
# Write audit.jsonl: FAKE Kubernetes audit events, one JSON object per line
cat > audit.jsonl <<'EOF'
{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"FAKE-0001","stage":"ResponseComplete","requestURI":"/apis/apps/v1/namespaces/portal/deployments","verb":"create","user":{"username":"jdoe","groups":["system:authenticated"]},"sourceIPs":["10.20.0.15"],"objectRef":{"resource":"deployments","namespace":"portal","name":"portal-export","apiGroup":"apps"},"responseStatus":{"code":201},"stageTimestamp":"2026-12-15T09:02:11Z"}
{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"FAKE-0002","stage":"ResponseComplete","requestURI":"/version","verb":"get","user":{"username":"system:anonymous","groups":["system:unauthenticated"]},"sourceIPs":["203.0.113.77"],"responseStatus":{"code":200},"stageTimestamp":"2026-12-16T02:14:40Z"}
{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"FAKE-0003","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/research/secrets","verb":"list","user":{"username":"system:serviceaccount:portal:portal-export","groups":["system:serviceaccounts","system:serviceaccounts:portal","system:authenticated"]},"sourceIPs":["10.244.1.17"],"objectRef":{"resource":"secrets","namespace":"research","apiVersion":"v1"},"responseStatus":{"code":200},"stageTimestamp":"2026-12-16T02:31:05Z"}
{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"FAKE-0004","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/research/secrets/research-db","verb":"get","user":{"username":"system:serviceaccount:portal:portal-export","groups":["system:serviceaccounts","system:serviceaccounts:portal","system:authenticated"]},"sourceIPs":["10.244.1.17"],"objectRef":{"resource":"secrets","namespace":"research","name":"research-db","apiVersion":"v1"},"responseStatus":{"code":200},"stageTimestamp":"2026-12-16T02:31:09Z"}
{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"FAKE-0005","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/research/configmaps/research-settings","verb":"get","user":{"username":"dana","groups":["system:authenticated"]},"sourceIPs":["10.20.0.31"],"objectRef":{"resource":"configmaps","namespace":"research","name":"research-settings","apiVersion":"v1"},"responseStatus":{"code":200},"stageTimestamp":"2026-12-16T08:45:00Z"}
{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"FAKE-0006","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/research/secrets","verb":"list","user":{"username":"system:anonymous","groups":["system:unauthenticated"]},"sourceIPs":["203.0.113.77"],"objectRef":{"resource":"secrets","namespace":"research","apiVersion":"v1"},"responseStatus":{"code":403},"stageTimestamp":"2026-12-16T09:12:30Z"}
EOF
# Write auditq.py: reads audit events and flags the requests worth a second look
cat > auditq.py <<'EOF'
"""Read Kubernetes audit events (audit.k8s.io/v1, JSON lines) and flag requests worth a second look,
whatever the response code. Flags: SECRET, ALL-NAMESPACES (every Secret of the cluster at once),
CROSS-NAMESPACE (a service account outside its own namespace), EXEC (a command in a running Pod),
TOKEN (a token made for a service account), WORKLOAD (a Pod, or an object that makes Pods, created or
changed), BINDING (rights granted or changed) and UNAUTHENTICATED (group system:unauthenticated).
Sample events here are hand-written in the documented format, not output from a real cluster."""
import json, sys
WORKLOADS = {'pods', 'deployments', 'daemonsets', 'statefulsets', 'replicasets', 'replicationcontrollers', 'jobs', 'cronjobs'}
seen = 0
for line in open(sys.argv[1]):
    if not line.strip(): continue
    e = json.loads(line)
    seen += 1
    o, user = e.get('objectRef') or {}, e.get('user') or {}
    u, verb, ns = user.get('username', '-'), e.get('verb', '-'), o.get('namespace')
    res, sub = o.get('resource'), o.get('subresource')
    flags = []
    if res == 'secrets': flags.append('SECRET' if ns else 'SECRET ALL-NAMESPACES')
    if u.startswith('system:serviceaccount:') and ns and ns != u.split(':')[2]: flags.append('CROSS-NAMESPACE')
    if (res, sub) == ('pods', 'exec'): flags.append('EXEC')
    if (res, sub) == ('serviceaccounts', 'token'): flags.append('TOKEN')
    if verb in ('create', 'update', 'patch') and not sub:
        if res in WORKLOADS: flags.append('WORKLOAD')
        if res in ('rolebindings', 'clusterrolebindings'): flags.append('BINDING')
    if 'system:unauthenticated' in user.get('groups', []): flags.append('UNAUTHENTICATED')
    target = '/'.join(filter(None, [ns, o.get('name') or res, sub])) if ns else e.get('requestURI', '-')
    code = (e.get('responseStatus') or {}).get('code', '-')     # a RequestReceived event has no code yet
    print('%s %-42s %-6s %-26s %3s %-13s %s' % (e.get('stageTimestamp', '-'), u, verb, target, code, (e.get('sourceIPs') or ['-'])[0], ' '.join(flags)))
if not seen: sys.exit('%s: no events read, so this says nothing about the cluster' % sys.argv[1])
EOF
# Read and flag the events
python3 auditq.py audit.jsonl
)
```
```text
2026-12-15T09:02:11Z jdoe                                       create portal/portal-export       201 10.20.0.15    WORKLOAD
2026-12-16T02:14:40Z system:anonymous                           get    /version                   200 203.0.113.77  UNAUTHENTICATED
2026-12-16T02:31:05Z system:serviceaccount:portal:portal-export list   research/secrets           200 10.244.1.17   SECRET CROSS-NAMESPACE
2026-12-16T02:31:09Z system:serviceaccount:portal:portal-export get    research/research-db       200 10.244.1.17   SECRET CROSS-NAMESPACE
2026-12-16T08:45:00Z dana                                       get    research/research-settings 200 10.20.0.31    
2026-12-16T09:12:30Z system:anonymous                           list   research/secrets           403 203.0.113.77  SECRET UNAUTHENTICATED
```

Only Dana's config read is normal. Joe started a copy of portal-export on the shared cluster on December 15 without Pat's approval. His Role let him, because it allows deployments in `portal`, but a right to do something isn't an approval. So the early copy is a finding of its own: ask Joe who agreed to it, and ask Pat to have it stopped or to accept it with an end date. Pod Security Admission can't catch this, because it checks settings, not approvals. The audit log can, if somebody compares it with the list of approved changes. `auditq.py` flags every new workload for one more reason: anyone who creates one can mount a Secret into it. The anonymous `/version` request from 203.0.113.77, the address from the November portal incident, succeeded: a default role lets unauthenticated clients read the version, which is what Shadowserver measured. By itself it is not a breach, but it shows the API server is reachable from that address. The two lines at 02:31 are what 24.3's attack would look like from the API server's side: portal-export's service account, from a Pod address, listing and then reading secrets in the research namespace, and succeeding. A detection rule for "service account reads secrets outside its namespace" catches it in minutes. At 09:12 the same outside address came back as `system:anonymous` and tried to list the secrets in `research`; authorization refused it with 403. That is why `auditq.py` flags anonymous requests by their group, not by a 401: one probe succeeded and one was refused, and a rule that looked only for 401 would have missed both.

### What to do with this finding

A successful read at 02:31 isn't the end of the work. It's the start. Whoever sent those requests holds the password of `research-db`, and the password works without Kubernetes. The `list` four seconds earlier counts too: a real API server answers it with every Secret in `research`, values included.

Read three times together first. At 02:14 an outside address learned the API server's version, at 02:31 a Pod's account took the secret, and at 09:12 the outside address asked for the same secrets without a credential. That looks like one visitor. The log doesn't prove it: the 02:31 requests came from a Pod address, and no line links that Pod to 203.0.113.77. So treat them as one case until something shows otherwise, and write down that this is an assumption.

Then work in this order:

1. Save the audit log and the Pod's own logs before anything is deleted.
2. Cut the access: remove the `jdoe-debug` binding and the unused Role `export-runner`, and turn off the token mount. Then scale the Deployment to 0 replicas, so that both of its Pods are deleted. Each Pod has its own token, which stays valid while the Pod exists. Deleting only one Pod isn't enough: the Deployment starts a new one at once, with the same bug. [Kubernetes objects and access](24-03_kubernetes-basics.md) (Lesson 24.3) showed these steps. Check that the old token now gets a 401. Somebody ran code in that Pod, so find out how. Scale it up again only when that bug is fixed and the passwords are replaced.
3. Replace every Secret the intruder got, and check that the old values are refused. Start with `research-db`, then the rest of `research`. `portal-db` belongs on the list as well: the Pod has it as a file, so no audit event would show that it was read. The binding allowed every Secret in the cluster, so look for other reads by this account too.
4. Search the database's own log from 02:31 on for sign-ins with the old password. The Kubernetes audit log can't show them, because nobody needs the API to use a password.
5. Look for every other request from 203.0.113.77 and from portal-export's account, on earlier days too. Look also for what the intruder may have added: new bindings, new tokens and new Pods. Remove what nobody can explain. A token made through the API and bound to no Pod ends only when it expires or its service account is deleted, so delete that account and make it again.
6. Limit the API server to the networks that need it: check that a request from outside no longer gets an answer.
7. Tell Dana, who owns the data, what was read, when, and what you don't know yet.

### Worked example: the other flags

Step 5 asks for the events that `audit.jsonl` doesn't have. `audit-flags.jsonl` holds one made-up sample for each. Read the first four together: they come from one account, one address and one morning. The fifth stands alone.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/policy
# Write audit-flags.jsonl: one FAKE sample event for each remaining flag
cat > audit-flags.jsonl <<'EOF'
{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"FAKE-0201","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/portal/pods","verb":"create","user":{"username":"platform-admin","groups":["platform-admins","system:authenticated"]},"sourceIPs":["10.20.0.15"],"objectRef":{"resource":"pods","namespace":"portal","name":"export-shell","apiVersion":"v1"},"responseStatus":{"code":201},"stageTimestamp":"2026-12-10T10:00:00Z"}
{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"FAKE-0202","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/portal/pods/export-shell/exec?command=sh","verb":"create","user":{"username":"platform-admin","groups":["platform-admins","system:authenticated"]},"sourceIPs":["10.20.0.15"],"objectRef":{"resource":"pods","namespace":"portal","name":"export-shell","apiVersion":"v1","subresource":"exec"},"responseStatus":{"code":101},"stageTimestamp":"2026-12-10T10:01:00Z"}
{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"FAKE-0203","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/portal/serviceaccounts/portal-export/token","verb":"create","user":{"username":"platform-admin","groups":["platform-admins","system:authenticated"]},"sourceIPs":["10.20.0.15"],"objectRef":{"resource":"serviceaccounts","namespace":"portal","name":"portal-export","apiVersion":"v1","subresource":"token"},"responseStatus":{"code":201},"stageTimestamp":"2026-12-10T10:02:00Z"}
{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"FAKE-0204","stage":"ResponseComplete","requestURI":"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings","verb":"create","user":{"username":"platform-admin","groups":["platform-admins","system:authenticated"]},"sourceIPs":["10.20.0.15"],"objectRef":{"resource":"clusterrolebindings","name":"jdoe-debug","apiGroup":"rbac.authorization.k8s.io","apiVersion":"v1"},"responseStatus":{"code":201},"stageTimestamp":"2026-12-10T10:03:00Z"}
{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"FAKE-0205","stage":"ResponseComplete","requestURI":"/api/v1/secrets","verb":"list","user":{"username":"system:serviceaccount:portal:portal-export","groups":["system:serviceaccounts","system:serviceaccounts:portal","system:authenticated"]},"sourceIPs":["10.244.1.17"],"objectRef":{"resource":"secrets","apiVersion":"v1"},"responseStatus":{"code":200},"stageTimestamp":"2026-12-10T10:04:00Z"}
EOF
# Read and flag them
python3 auditq.py audit-flags.jsonl
# Make an empty file
: > audit-empty.jsonl
# Read the empty file; || true keeps the block going after the script's error status
python3 auditq.py audit-empty.jsonl || true
)
```
```text
2026-12-10T10:00:00Z platform-admin                             create portal/export-shell        201 10.20.0.15    WORKLOAD
2026-12-10T10:01:00Z platform-admin                             create portal/export-shell/exec   101 10.20.0.15    EXEC
2026-12-10T10:02:00Z platform-admin                             create portal/portal-export/token 201 10.20.0.15    TOKEN
2026-12-10T10:03:00Z platform-admin                             create /apis/rbac.authorization.k8s.io/v1/clusterrolebindings 201 10.20.0.15    BINDING
2026-12-10T10:04:00Z system:serviceaccount:portal:portal-export list   /api/v1/secrets            200 10.244.1.17   SECRET ALL-NAMESPACES
audit-empty.jsonl: no events read, so this says nothing about the cluster
```

The last event is the worst. One request without a namespace returned every Secret in the cluster, values included, so every one of those passwords needs replacing. The others are ways to get there or to stay: a new Pod that can mount a Secret, a command inside a Pod, a token that works outside it, and a binding that grants the rights. Administrators do all four for good reasons, so ask who, and whether it was planned.

Here "who" has no good answer. The binding in the sample has the name from 24.3, `jdoe-debug`, and the log says that `platform-admin` made it, like the Pod, the shell and the token before it. Several administrators share that account. It was used from 10.20.0.15, the address from which `jdoe` created the Deployment in the first log. 24.3's RBAC file doesn't settle it: for `create clusterrolebindings`, `rbac.py` answers `no` for `jdoe`, and `no` for `platform-admin` too, although the log shows that this account did it. So the file doesn't show every right in the cluster, and the model also ignores the groups a user belongs to and Kubernetes' default ClusterRoles. What names the account is the log. So far nobody is accused: a name such as `jdoe-debug` proves nothing, and an address shows a computer, not a person. Ask Joe, and ask the administrators who share the account, who used it that morning.

The binding is the smaller half of this finding. If you only delete it, whoever can use `platform-admin` can make it again tomorrow. So the fix covers that access too: replace the shared credential, give each administrator a named account of their own, and tell Pat that a shared account with these rights was in use.

The empty file matters too. No events can mean a quiet night, or that auditing is off. The script says so and ends with an error, so nobody reads silence as good news.

### Runtime visibility

The audit log only sees requests to the Kubernetes API. Everything a compromised container does without the API, such as starting a shell, downloading a tool or connecting to a database directly, never appears there. Runtime visibility means watching process starts, file changes and network connections inside containers on each node, usually with a security agent that observes system calls. The useful rules are about what is unusual for a workload: portal-export never starts a shell, so a shell process in it is an alert. Network policy decides what is allowed; runtime visibility tells you what was attempted.

### Supported versions and version skew

Kubernetes ships security fixes only for recent releases. The project maintains release branches for the most recent three minor versions, each with about a year of patch support. Its schedule, as re-read for this lesson on December 23, 2026, lists 1.36, 1.37 and 1.38 (released December 16, 2026), plus 1.35, which overlaps with them until its end of life on February 28, 2027 (maintenance mode from December 28, 2026); 1.34 reached end of life on October 27, 2026. The worked example below uses the schedule as it stood on November 7, 2026, before 1.38 came out. **Version skew** is the difference in version between the components of one cluster. The documentation allows a kubelet (the agent on each node) to be up to three minor versions older than the API server but never newer, and `kubectl` to be within one minor version either way. That is why an upgrade goes API server first, then the kubelets. The API server itself may not skip a minor version, even in a cluster with only one API server: to get from 1.35 to 1.37 it runs 1.36 in between.

### Worked example: check the cluster's versions

`skew.py` checks a FAKE inventory against those dated rules.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/policy
# Write skew.py: checks a cluster inventory against the Kubernetes release schedule and version skew policy (as fetched 2026-11-07)
cat > skew.py <<'EOF'
"""Check a cluster inventory against the Kubernetes release schedule and version skew policy as
fetched on 2026-11-07: supported minors 1.35 (maintenance from 2026-12-28, end of life 2027-02-28),
1.36 and 1.37; kubelet no newer than the API server and at most three minors older; kubectl within
one minor of the API server. Re-check the schedule before relying on these dates."""
import json, sys
SUPPORTED = {35: 'end of life 2027-02-28, maintenance mode from 2026-12-28', 36: 'end of life 2027-06-28', 37: 'end of life 2027-10-28'}
inv = json.load(open(sys.argv[1]))
minor = lambda v: int(v.split('.')[1])
api = minor(inv['apiserver'])
def support(v): return SUPPORTED.get(minor(v), 'NOT SUPPORTED upstream')
print('api server %s: %s' % (inv['apiserver'], support(inv['apiserver'])))
for n, v in sorted(inv['kubelets'].items()):
    skew = api - minor(v)
    ok = 0 <= skew <= 3
    print('kubelet %-7s %-7s %d minor(s) behind: %s; %s' % (n, v, skew, 'skew ok' if ok else 'OUTSIDE SKEW POLICY', support(v)))
k = inv['kubectl']
print('kubectl %s: %s' % (k, 'skew ok' if abs(minor(k) - api) <= 1 else 'OUTSIDE SKEW POLICY (must be within one minor)'))
EOF
# Write inventory.json: FAKE component versions of the shared cluster
cat > inventory.json <<'EOF'
{"_note": "FAKE inventory of Northstar's shared cluster, 2026-12-14 (teaching data)",
 "apiserver": "1.35.9", "kubectl": "1.37.1",
 "kubelets": {"node-a": "1.35.9", "node-b": "1.34.12", "node-c": "1.31.14"}}
EOF
# Check the versions
python3 skew.py inventory.json
)
```
```text
api server 1.35.9: end of life 2027-02-28, maintenance mode from 2026-12-28
kubelet node-a  1.35.9  0 minor(s) behind: skew ok; end of life 2027-02-28, maintenance mode from 2026-12-28
kubelet node-b  1.34.12 1 minor(s) behind: skew ok; NOT SUPPORTED upstream
kubelet node-c  1.31.14 4 minor(s) behind: OUTSIDE SKEW POLICY; NOT SUPPORTED upstream
kubectl 1.37.1: OUTSIDE SKEW POLICY (must be within one minor)
```

The API server runs a supported version, but it enters maintenance mode in December, so the next upgrade needs planning now. node-b's kubelet is within the skew policy but its version no longer gets fixes. node-c is four minor versions behind, outside the skew policy and long unsupported: it must be upgraded or drained before portal-export can safely land on it. Even the administrator's `kubectl` is two minors ahead. The script checks only minor versions. The API server and node-a are also a patch behind: on November 19, 2026, Kubernetes' own release pointer for 1.35 named 1.35.10, and patch releases carry the security fixes. Upgrades are a security control: a cluster that cannot be upgraded stops getting fixes for exactly the escape bugs in 24.1 and 24.2.

### Check your understanding

6. A colleague found a successful read of the research database secret in the Kubernetes audit log. Explain which fields of that entry identify the caller and its source address. Then name what must be replaced, and the log where its use would show.
7. Name one thing a compromised container could do that the Kubernetes audit log would never show.
8. A colleague says node-b's kubelet is fine because it's within the skew policy. Explain why it's still a finding.

## Common mistakes

**Writing NetworkPolicies for a plugin that does not enforce them.** The objects are accepted and do nothing. Test that blocked traffic is actually blocked.

**Default deny without the internal paths.** Isolating a namespace also cuts its own services off from each other. List every needed path before switching it on. With egress default deny, that list includes DNS.

**Calling a base64 Secret encrypted.** It is encoding. Turn on encryption at rest, scope RBAC on Secrets, and keep values out of repositories.

**Verifying signatures on tags.** A signature belongs to a digest. Pin the digest first, then verify.

**Treating the cluster version as someone else's problem.** Unsupported versions stop getting the fixes that container escapes need. Track the schedule and the skew of every node.

## Try it

Parts 1 to 6 take about 75 minutes, and Part 7, where you write a program yourself, about 45 more. Parts 1 to 6 work in `~/m24lab/policy`, the folder the worked examples filled; Part 7 has a folder of its own. Parts 1 to 6 reuse `cluster.yaml`, `netpol-research.yaml`, `netpol.py`, `pss.py`, `ns-portal.yaml`, `sign.py`, `trusted.json`, `auditq.py` and `skew.py`. If a block stops with `No such file or directory`, run the worked examples' blocks again in order (the cosign block is optional); they rewrite their own files and are safe to repeat. Part 6 also needs `audit-night2.jsonl` from Part 4 and `~/sigma-venv` (Before you start). Each Try it block writes its own new file with `>`, so running a part twice gives the same result.

**Part 1: Open one path through default deny**

Purpose: write the exception that default deny needs, and prove it opens only that path.

Do: the block writes `netpol-db.yaml`, a policy that selects `research-db` and allows ingress from `research-api` on 5432, then evaluates Dana's policies with yours and keeps only the lines that end at the database.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/policy
# Write netpol-db.yaml: a policy that selects research-db pods and allows ingress from research-api pods on port 5432
cat > netpol-db.yaml <<'EOF'
kind: NetworkPolicy
metadata: {namespace: research, name: db-from-api}
spec:
  podSelector: {matchLabels: {app: research-db}}
  policyTypes: [Ingress]
  ingress:
  - from: [{podSelector: {matchLabels: {app: research-api}}}]
    ports: [{port: 5432}]
EOF
# Evaluate with all three files and keep only connections to research-db (-- ends grep's options)
python3 netpol.py cluster.yaml netpol-research.yaml netpol-db.yaml | grep -- '-> research/research-db'
)
```
```text
portal/portal-export   -> research/research-db 5432  blocked
portal/portal-web      -> research/research-db 5432  blocked
research/research-api  -> research/research-db 5432  allowed
```

Expected: three lines. `research-api` to `research-db` on 5432 is `allowed`, and both portal Pods stay `blocked`.

If it differs: if `research-api` is still `blocked`, check that you copied the whole block, including `app: research-api` and `port: 5432`. If a portal line says `allowed`, the policy has gained a `namespaceSelector`; a `podSelector` peer on its own matches only Pods in the policy's namespace. A real cluster would also need its network plugin to enforce the policy, which no model can show.

**Part 2: Admit or reject a backup job**

Purpose: check a Pod template against the profiles and read both modes.

Do: a backup job for the portal namespace drops all capabilities, runs as non-root with RuntimeDefault seccomp, and mounts the host's `/var/log`. Before you run the block, write down your prediction: admitted, admitted with a warning, or rejected.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/policy
# Write dep-backup.yaml: a FAKE backup Deployment for portal
cat > dep-backup.yaml <<'EOF'
kind: Deployment
metadata: {namespace: portal, name: portal-backup}
spec:
  template:
    spec:
      volumes: [{name: host-logs, hostPath: {path: /var/log}}]
      containers:
      - name: backup
        image: registry.lab.test/portal/portal-backup@sha256:4b1e00EXAMPLE
        securityContext: {runAsNonRoot: true, runAsUser: 10002, allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}, seccompProfile: {type: RuntimeDefault}}
EOF
# Check it; if pss.py exits nonzero, print the exit status
python3 pss.py ns-portal.yaml dep-backup.yaml || echo "  (exit $?)"
)
```
```text
portal-backup: Warning: would violate PodSecurity "restricted": hostPath volume
portal-backup: REJECTED pods by enforce=baseline: hostPath volume
  (exit 1)
```

Expected: a warning line and a `REJECTED` line, both naming `hostPath volume`, then `(exit 1)`.

If it differs: if it says `pods admitted`, the `volumes:` line did not make it into `dep-backup.yaml`; run the whole block again. A real cluster's restricted warning would also report the volume-type rule, which `pss.py` does not check.

**Part 3: Sign with the wrong key**

Purpose: show that a signature counts only when the key is trusted.

Do: an attacker who can push to the registry signs the reviewed digest with their own key and publishes that signature. The block makes that signature with a different FAKE seed and runs the admission check.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/policy
# Keep the reviewed manifest's digest in D
D=sha256:$(printf 'FAKE manifest for portal-export 1.4.0\n' | sha256sum | cut -d' ' -f1)
# Write signatures-attacker.json: a signature over that digest made with an attacker's key
echo "{\"$D\": [\"$(python3 sign.py sign FAKE-attacker-seed $D)\"]}" > signatures-attacker.json
# Ask admission about the image by digest with only that signature
python3 sign.py admit trusted.json signatures-attacker.json registry.lab.test/portal/portal-export@$D || true
)
```
```text
REJECT registry.lab.test/portal/portal-export@sha256:63fc6b36c05d...: no valid signature from a trusted key
```

Expected: one `REJECT` line ending `no valid signature from a trusted key`.

If it differs: `ADMIT ... signed by ci-release` means the seed in your copy is `FAKE-northstar-ci-seed`, the CI key's own seed. `ModuleNotFoundError` means the cryptography package is missing: see Before you start.

**Part 4: Triage a second night of audit events**

Purpose: read audit events and tell a finding from expected noise.

Do: the block writes `audit-night2.jsonl`, four more hand-written FAKE events from the night after the one you read, and reads them with `auditq.py`. One fact you need: the platform team's documented job `cert-renewer` reads its one Secret, `platform/cert-renewer-key`, through the API every night from 10.244.3.4. Before you read the output, predict the flags on each line. Then write one triage sentence per flagged line: alert, ticket or expected, and why. Use what you know from the first night.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/policy
# Write audit-night2.jsonl: a second night of FAKE audit events
cat > audit-night2.jsonl <<'EOF'
{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"FAKE-0101","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/portal/secrets/portal-db","verb":"get","user":{"username":"system:serviceaccount:portal:portal-export","groups":["system:serviceaccounts","system:serviceaccounts:portal","system:authenticated"]},"sourceIPs":["10.244.1.17"],"objectRef":{"resource":"secrets","namespace":"portal","name":"portal-db","apiVersion":"v1"},"responseStatus":{"code":200},"stageTimestamp":"2026-12-17T01:10:00Z"}
{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"FAKE-0102","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/portal/configmaps/portal-settings","verb":"get","user":{"username":"system:serviceaccount:research:research-sync","groups":["system:serviceaccounts","system:serviceaccounts:research","system:authenticated"]},"sourceIPs":["10.244.2.9"],"objectRef":{"resource":"configmaps","namespace":"portal","name":"portal-settings","apiVersion":"v1"},"responseStatus":{"code":403},"stageTimestamp":"2026-12-17T01:42:13Z"}
{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"FAKE-0103","stage":"ResponseComplete","requestURI":"/version","verb":"get","user":{"username":"system:anonymous","groups":["system:unauthenticated"]},"sourceIPs":["198.51.100.23"],"responseStatus":{"code":200},"stageTimestamp":"2026-12-17T03:05:51Z"}
{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"FAKE-0104","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/platform/secrets/cert-renewer-key","verb":"get","user":{"username":"system:serviceaccount:platform:cert-renewer","groups":["system:serviceaccounts","system:serviceaccounts:platform","system:authenticated"]},"sourceIPs":["10.244.3.4"],"objectRef":{"resource":"secrets","namespace":"platform","name":"cert-renewer-key","apiVersion":"v1"},"responseStatus":{"code":200},"stageTimestamp":"2026-12-17T04:00:00Z"}
EOF
# Read and flag them
python3 auditq.py audit-night2.jsonl
)
```
```text
2026-12-17T01:10:00Z system:serviceaccount:portal:portal-export get    portal/portal-db           200 10.244.1.17   SECRET
2026-12-17T01:42:13Z system:serviceaccount:research:research-sync get    portal/portal-settings     403 10.244.2.9    CROSS-NAMESPACE
2026-12-17T03:05:51Z system:anonymous                           get    /version                   200 198.51.100.23 UNAUTHENTICATED
2026-12-17T04:00:00Z system:serviceaccount:platform:cert-renewer get    platform/cert-renewer-key  200 10.244.3.4    SECRET
```

Expected: four lines in time order, one per event, with the flags in the last column. Compare them with your prediction before you write.

If it differs: `No such file or directory` for `auditq.py` means you need the audit worked example's block first. A `JSONDecodeError` means an event line was cut short when you copied it; run the whole block again.

**Part 5: Decide on an upgrade plan**

Purpose: make and write the reviewer's decision on a version plan.

Do: someone proposes this plan for January: the API server and `kubectl` to 1.36.6, node-a's kubelet already moved to 1.37.2, node-b and node-c to 1.35.10. The block writes it to `inventory-plan.json` and checks it with `skew.py`. Then write a short note for Pat: approve or reject the plan, the line and rule that decide it, the corrected order, and what `skew.py`'s verdict does not prove about the real cluster. For the order, use the inventory from the worked example too: today the API server runs 1.35.9, node-b's kubelet 1.34.12, node-c's 1.31.14 and `kubectl` is 1.37.1. Only node-a has changed since then: its kubelet runs 1.37.2 today.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/policy
# Write inventory-plan.json: the FAKE upgrade plan's versions
cat > inventory-plan.json <<'EOF'
{"_note": "FAKE upgrade plan for Northstar's shared cluster, January 2027 (teaching data)",
 "apiserver": "1.36.6", "kubectl": "1.36.6",
 "kubelets": {"node-a": "1.37.2", "node-b": "1.35.10", "node-c": "1.35.10"}}
EOF
# Check the plan
python3 skew.py inventory-plan.json
)
```
```text
api server 1.36.6: end of life 2027-06-28
kubelet node-a  1.37.2  -1 minor(s) behind: OUTSIDE SKEW POLICY; end of life 2027-10-28
kubelet node-b  1.35.10 1 minor(s) behind: skew ok; end of life 2027-02-28, maintenance mode from 2026-12-28
kubelet node-c  1.35.10 1 minor(s) behind: skew ok; end of life 2027-02-28, maintenance mode from 2026-12-28
kubectl 1.36.6: skew ok
```

Expected: one line for the API server, one per kubelet and one for `kubectl`. The lines of node-b, node-c and `kubectl` say `skew ok`. Node-a's line reads `-1 minor(s) behind: OUTSIDE SKEW POLICY`. `skew.py` counts how many minors a kubelet is behind the API server, so -1 means one minor ahead of it. Find the line in the output that decides the plan before you write your note.

If it differs: `No such file or directory` for `skew.py` means you need the version worked example's block first. `skew.py` reads only the minor version, so a patch number you change does not change a verdict.

**Part 6: Write and test a Sigma rule for the cross-namespace Secret read**

Purpose: turn the audit finding into a detection rule, test it against events that must alert and events that must not, and see where a first draft is wrong.

Do: the audit worked example said a rule for "service account reads secrets outside its namespace" would catch 24.3's attack. The block writes a wider rule in Sigma, one that alerts on any service account reading Secrets, and tests it the way [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4) did: sigma-cli's SQLite backend converts the rule into a query, and `sigmasql.py` loads the sample events into a table in memory, runs the query and grades each event. Three things are new here:

- The log source. `product: kubernetes` with `service: audit` is what the public SigmaHQ rule repository uses for audit log rules, and its rules name nested fields with dots, as `objectRef.resource` and `user.username` do here.
- Nested fields. An audit event is nested JSON and a SQL table is flat. This `sigmasql.py` is [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4)'s loader with two changes, both stated in its docstring. It flattens each event, so the value at `objectRef` then `resource` goes into a column named `objectRef.resource` (a list such as `sourceIPs` is stored as its JSON text), and it prints the columns you name on the command line. The backend does not flatten anything: it only writes the dotted name into the query, inside backquotes. In a real SIEM the log pipeline does this job, and the field names it produces decide whether a rule can match.
- The samples. `sa-pos.jsonl` holds the three events that must alert: FAKE-0003 and FAKE-0004 from `audit.jsonl`, and FAKE-0101 from Part 4's `audit-night2.jsonl`, the stolen account coming back. `sa-neg.jsonl` holds the other four events of the first night and the other three of the second, which must not.

Version 1 alerts when any service account gets or lists Secrets. Before you read the output, predict which of the seven negative events it gets wrong. Version 2 adds a filter for one documented workload, named by its account, its namespace and its one Secret. A filter for the whole `portal` namespace would also have quieted version 1, and would have hidden FAKE-0101. Then write a note of three or four sentences for Pat: whether version 2 is ready for the shared cluster, the evidence, and what this test does not prove.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so grep matches plain bytes and any messages stay in English on every machine, and put ~/sigma-venv's bin folder first in PATH so sigma means that venv's sigma-cli
export LC_ALL=C PATH="$HOME/sigma-venv/bin:$PATH"
# Work in the lab folder
cd ~/m24lab/policy
# Write sigmasql.py: loads flattened JSON records into SQLite and runs a converted Sigma rule against the positive and negative samples
cat > sigmasql.py <<'EOF'
#!/usr/bin/env python3
"""Run a Sigma rule converted by sigma-cli's SQLite backend against positive and negative samples.
The loader from Lesson 15.4 with two changes: a nested JSON object becomes dotted column names
({"user": {"username": "x"}} is stored in a column named user.username; a list is kept as its JSON
text), and the columns to print are named on the command line.
Usage: sigmasql.py RULE.sql positives.jsonl negatives.jsonl COLUMN [COLUMN ...]"""
import json, sqlite3, sys

def flat(obj, prefix=''):
    out = {}
    for k, v in obj.items():
        if isinstance(v, dict): out.update(flat(v, prefix + k + '.'))
        elif isinstance(v, list): out[prefix + k] = json.dumps(v)
        else: out[prefix + k] = v
    return out

lines = [l for l in open(sys.argv[1]) if l.startswith('SELECT')]   # one converted rule per file
if len(lines) != 1:
    sys.exit('expected one SELECT line in %s, found %d' % (sys.argv[1], len(lines)))
query = lines[0].strip().rstrip(';')
events = []
for path, want in ((sys.argv[2], True), (sys.argv[3], False)):
    events += [(flat(json.loads(line)), want) for line in open(path) if line.strip()]
fields = sorted({k for e, _ in events for k in e})
db = sqlite3.connect(':memory:')
db.execute('CREATE TABLE logs (row_id INTEGER, %s)' % ', '.join('"%s"' % f for f in fields))
for i, (e, _) in enumerate(events):
    db.execute('INSERT INTO logs VALUES (?, %s)' % ', '.join('?' * len(fields)), [i] + [e.get(f) for f in fields])
hits = {row[0] for row in db.execute('SELECT row_id FROM (%s)' % query)}
failed = 0
for i, (e, want) in enumerate(events):
    ok = (i in hits) == want
    failed += not ok
    print('  %s  %-8s %s' % ('PASS' if ok else 'FAIL', 'positive' if want else 'negative',
          '  '.join(str(e.get(c, '-')) for c in sys.argv[4:])))
print('%d failed' % failed)
sys.exit(1 if failed else 0)
EOF
# Put events FAKE-0003, FAKE-0004 and FAKE-0101 into sa-pos.jsonl (must alert)
cat audit.jsonl audit-night2.jsonl | grep -E '"FAKE-(0003|0004|0101)"' > sa-pos.jsonl
# Put every other event from both nights into sa-neg.jsonl (must not alert)
cat audit.jsonl audit-night2.jsonl | grep -vE '"FAKE-(0003|0004|0101)"' > sa-neg.jsonl
# Write version 1 of the Sigma rule: a service account reads Secrets
cat > sa-secrets-v1.yml <<'EOF'
title: Service account reads Secrets
id: 9b2e6f40-3c1d-4a7e-8f52-6d0c9e4b7a02
status: experimental
description: FAKE lab rule for hand-written events. A service account gets or lists Secrets.
author: Northstar lab
date: 2026-12-17
logsource:
    product: kubernetes
    service: audit
detection:
    selection:
        objectRef.resource: 'secrets'
        verb:
            - 'get'
            - 'list'
        user.username|startswith: 'system:serviceaccount:'
    condition: selection
falsepositives:
    - A workload reading its own Secret
level: medium
EOF
# Write version 2: a service account reads Secrets, except one documented workload reading its one Secret
cat > sa-secrets-v2.yml <<'EOF'
title: Service account reads Secrets, except documented workloads
id: 9b2e6f40-3c1d-4a7e-8f52-6d0c9e4b7a02
status: experimental
description: FAKE lab rule for hand-written events. A service account gets or lists Secrets, except cert-renewer getting its own key.
author: Northstar lab
date: 2026-12-17
modified: 2026-12-17
logsource:
    product: kubernetes
    service: audit
detection:
    selection:
        objectRef.resource: 'secrets'
        verb:
            - 'get'
            - 'list'
        user.username|startswith: 'system:serviceaccount:'
    filter_cert_renewer:
        verb: 'get'
        user.username: 'system:serviceaccount:platform:cert-renewer'
        objectRef.namespace: 'platform'
        objectRef.name: 'cert-renewer-key'
    condition: selection and not filter_cert_renewer
falsepositives:
    - Another workload with a documented need to read a Secret through the API, until it has its own filter
level: medium
EOF
# For each version of the rule
for r in sa-secrets-v1 sa-secrets-v2; do
  # Convert it to an SQL query with sigma-cli's SQLite backend (-t = target) and save it
  sigma convert -t sqlite $r.yml > $r.sql
  # Show the query
  cat $r.sql
  # Run it against both samples, printing five columns; if sigmasql.py fails, print its exit status
  python3 sigmasql.py $r.sql sa-pos.jsonl sa-neg.jsonl auditID user.username verb objectRef.namespace responseStatus.code || echo "sigmasql.py exit status $?"
done
)
```
```text
Parsing Sigma rules
SELECT * FROM logs WHERE `objectRef.resource`='secrets' AND (verb='get' OR verb='list') AND `user.username` LIKE 'system:serviceaccount:%' ESCAPE '\'
  PASS  positive FAKE-0003  system:serviceaccount:portal:portal-export  list  research  200
  PASS  positive FAKE-0004  system:serviceaccount:portal:portal-export  get  research  200
  PASS  positive FAKE-0101  system:serviceaccount:portal:portal-export  get  portal  200
  PASS  negative FAKE-0001  jdoe  create  portal  201
  PASS  negative FAKE-0002  system:anonymous  get  -  200
  PASS  negative FAKE-0005  dana  get  research  200
  PASS  negative FAKE-0006  system:anonymous  list  research  403
  PASS  negative FAKE-0102  system:serviceaccount:research:research-sync  get  portal  403
  PASS  negative FAKE-0103  system:anonymous  get  -  200
  FAIL  negative FAKE-0104  system:serviceaccount:platform:cert-renewer  get  platform  200
1 failed
sigmasql.py exit status 1
Parsing Sigma rules
SELECT * FROM logs WHERE (`objectRef.resource`='secrets' AND (verb='get' OR verb='list') AND `user.username` LIKE 'system:serviceaccount:%' ESCAPE '\') AND (NOT COALESCE((verb='get' AND `user.username`='system:serviceaccount:platform:cert-renewer' AND `objectRef.namespace`='platform' AND `objectRef.name`='cert-renewer-key'), 0))
  PASS  positive FAKE-0003  system:serviceaccount:portal:portal-export  list  research  200
  PASS  positive FAKE-0004  system:serviceaccount:portal:portal-export  get  research  200
  PASS  positive FAKE-0101  system:serviceaccount:portal:portal-export  get  portal  200
  PASS  negative FAKE-0001  jdoe  create  portal  201
  PASS  negative FAKE-0002  system:anonymous  get  -  200
  PASS  negative FAKE-0005  dana  get  research  200
  PASS  negative FAKE-0006  system:anonymous  list  research  403
  PASS  negative FAKE-0102  system:serviceaccount:research:research-sync  get  portal  403
  PASS  negative FAKE-0103  system:anonymous  get  -  200
  PASS  negative FAKE-0104  system:serviceaccount:platform:cert-renewer  get  platform  200
0 failed
```

Expected: for each version, `Parsing Sigma rules`, the converted query and ten graded events. Version 1 ends with `1 failed` and `sigmasql.py exit status 1`; version 2 ends with `0 failed`. Compare the failing line with your prediction, and find the filter in the second query: it is the part inside `NOT COALESCE(...)`.

If it differs: `Command 'sigma' not found` (Ubuntu's message in an interactive terminal, which may offer a package named sigma-align, an unrelated program: do not install it) or `sigma: command not found` means `~/sigma-venv` is missing: build it (Before you start) or read the captured output. `No such file or directory` for `audit-night2.jsonl` means you need Part 4's block first, and for `audit.jsonl` the audit worked example's. `no such column` means the rule names a field that no sample event has; check its spelling. `expected one SELECT line` means the conversion failed; read the error printed above it.

**Part 7: Write it from blank: a reviewer for network policies**

Purpose: before a team joins the shared cluster, somebody reads its manifests. A small program reads them the same way every time. It is the first step to Mission 24: there too, your program reads a package of manifests and prints one JSON object with its findings, but for twelve other rules.

Do: The rules are those of the write-it-from-blank parts in Module 8. Start from an empty file and type the code yourself. You may look at this lesson's programs and at Python's own help; don't paste from them, and don't ask an AI assistant to write it, because the point is to find out what you can produce alone. You need Python 3 and PyYAML, which this lesson already uses, and no cluster. Plan 45 minutes, then compare with "Check your answers".

Write `review_net.py` in `~/m24own`. It is started as `python3 review_net.py FILE`. FILE holds several YAML documents, as `cluster-net.yaml` below does. The program looks at three kinds of object, `Namespace`, `Deployment` and `NetworkPolicy`, and skips every other kind and every empty document. They can stand in any order, and a policy may belong to a namespace that has no `Namespace` object in the file. Check such a policy all the same. It reports what breaks a rule:

| Rule | What breaks it | `object` | `path` |
|---|---|---|---|
| `no-default-deny` | A `Namespace` object has no default-deny policy for ingress. That is a policy in this namespace with an empty `podSelector`, with `Ingress` among its `policyTypes`, and without ingress rules: `ingress` is missing or an empty list | `Namespace/portal` | `metadata.name` |
| `selects-nothing` | A policy's `podSelector` names labels, and no Deployment in the policy's namespace has all of them in its Pod template. Often that is a typing error, and the Pods it was meant for stay open | `NetworkPolicy/portal/web-in` | `spec.podSelector` |
| `no-ports` | An ingress rule has no `ports`, or an empty list. It opens every port | `NetworkPolicy/portal/web-in` | `spec.ingress[0]` |
| `split-peer` | The `from` list of one ingress rule has a peer with only a `namespaceSelector` and another peer with only a `podSelector`. Each of them lets Pods in by itself, and often one peer with both was meant | `NetworkPolicy/portal/web-in` | `spec.ingress[0]` |

More about the input:

- If a policy has no `policyTypes`, `Ingress` counts as set.
- Selectors here use `matchLabels` only. A selector with empty `matchLabels` is an empty selector, and an empty selector selects every Pod.
- The number in `spec.ingress[0]` is the place of the rule in the list, counted from 0.

The output is one JSON object and nothing else: `{"findings": [{"object": "Namespace/portal", "path": "metadata.name", "rule": "no-default-deny"}]}`. Sort the findings by object, then path, then rule. With no findings the list is empty. The exit status is 0. If the file can't be read or isn't YAML, print a message of your own to standard error, nothing to standard output, and exit with status 2.

This block writes the sample and the checker. Read the sample first and mark by hand what your program should find. Then read `CASES` in the checker: each line there is one namespace with its policies and the findings they must give.

**Linux**

```bash
# Make a folder for your own work and move into it
mkdir -p ~/m24own && cd ~/m24own
# Write cluster-net.yaml: two made-up namespaces, two workloads and three policies
cat > cluster-net.yaml <<'EOF'
# FAKE namespaces, workloads and network policies (teaching data)
kind: Namespace
metadata: {name: portal}
---
kind: Namespace
metadata: {name: research}
---
kind: Deployment
metadata: {namespace: portal, name: portal-web}
spec: {template: {metadata: {labels: {app: portal-web, tier: front}}}}
---
kind: Deployment
metadata: {namespace: research, name: research-db}
spec: {template: {metadata: {labels: {app: research-db}}}}
---
kind: NetworkPolicy
metadata: {namespace: research, name: default-deny}
spec: {podSelector: {}, policyTypes: [Ingress]}
---
kind: NetworkPolicy
metadata: {namespace: research, name: db-from-backup}
spec:
  podSelector: {matchLabels: {app: research-db}}
  policyTypes: [Ingress]
  ingress:
  - from: [{podSelector: {matchLabels: {app: research-api}}}]
    ports: [{port: 5432}]
  - from:
    - namespaceSelector: {matchLabels: {team: platform}}
    - podSelector: {matchLabels: {app: backup}}
    ports: [{port: 5432}]
---
kind: NetworkPolicy
metadata: {namespace: portal, name: web-in}
spec:
  podSelector: {matchLabels: {app: portal-wbe}}
  ingress:
  - from: [{namespaceSelector: {matchLabels: {team: edge}}}]
EOF
# Write check_review.py: the checker
cat > check_review.py <<'PY'
"""check_review.py: judges review_net.py (Lesson 24.4, Part 7). Every object is made up."""
import json, os, random, subprocess, sys, tempfile
import yaml

ANSWER = 'review_net.py'
PORTS, WEB = [{'port': 8443}], {'matchLabels': {'app': 'web'}}
NS, POD = {'namespaceSelector': {'matchLabels': {'team': 'edge'}}}, {'podSelector': {'matchLabels': {'app': 'api'}}}


def policy(selector=WEB, types=('Ingress',), **rules):
    """The spec of one NetworkPolicy. types=None leaves policyTypes out."""
    return dict({'podSelector': selector}, **({'policyTypes': list(types)} if types else {}), **rules)


def rule(*peers, ports=PORTS):
    return dict({'from': list(peers)}, **({'ports': ports} if ports else {}))


DENY, GOOD = policy({}), policy(ingress=[rule(POD)])
NO_DENY = ('NAMESPACE', 'metadata.name', 'no-default-deny')
# Every test is one namespace: its policies, and the findings they must give. P1 is the first policy, P2 the second.
CASES = {
    'a namespace that breaks no rule': [
        ([DENY, GOOD], []), ([GOOD, DENY], []),
        ([DENY, policy({'matchLabels': {'app': 'jobs', 'tier': 'back'}}, ingress=[rule(POD)])], [])],
    'a namespace without a policy': [([], [NO_DENY])],
    'policies, but no default deny among them': [
        ([GOOD], [NO_DENY]), ([policy()], [NO_DENY]), ([policy({}, ingress=[rule(POD)])], [NO_DENY]),
        ([policy({}, ingress=[rule(POD, ports=None)])], [NO_DENY, ('P1', 'spec.ingress[0]', 'no-ports')]),
        ([policy({}, ingress=[{}])], [NO_DENY, ('P1', 'spec.ingress[0]', 'no-ports')]),
        ([policy({}, types=['Egress'])], [NO_DENY])],
    'a default deny written in another way': [
        ([policy({}, types=None)], []), ([policy({}, ingress=[])], []), ([policy({}, types=['Egress', 'Ingress'])], []),
        ([policy({'matchLabels': {}})], []), ([policy({}, types=['Ingress', 'Egress'], egress=[{}])], [])],
    'a rule without ports': [
        ([DENY, policy(ingress=[rule(POD), rule(NS, ports=None)])], [('P2', 'spec.ingress[1]', 'no-ports')]),
        ([DENY, policy(ingress=[dict(rule(POD), ports=[])])], [('P2', 'spec.ingress[0]', 'no-ports')])],
    'the two selectors as two peers': [
        ([DENY, policy(ingress=[rule(NS, POD)])], [('P2', 'spec.ingress[0]', 'split-peer')]),
        ([DENY, policy(ingress=[rule(POD), rule(POD, dict(NS, **POD), NS)])], [('P2', 'spec.ingress[1]', 'split-peer')]),
        ([DENY, policy(ingress=[rule({'namespaceSelector': {}}, POD)])], [('P2', 'spec.ingress[0]', 'split-peer')])],
    'the two selectors in one peer, or in two rules': [
        ([DENY, policy(ingress=[rule(dict(NS, **POD))])], []), ([DENY, policy(ingress=[rule(NS), rule(POD)])], []),
        ([DENY, policy(ingress=[rule(NS, NS), rule(POD, POD), rule(dict(NS, **POD), POD)])], [])],
    'a policy that selects no workload': [
        ([DENY, policy({'matchLabels': {'app': 'wbe'}}, ingress=[rule(POD)])], [('P2', 'spec.podSelector', 'selects-nothing')]),
        ([DENY, policy({'matchLabels': {'app': 'web', 'tier': 'back'}}, ingress=[rule(POD)])],
         [('P2', 'spec.podSelector', 'selects-nothing')]),
        ([DENY, policy({'matchLabels': {'role': 'web'}}, ingress=[rule(POD)])],
         [('P2', 'spec.podSelector', 'selects-nothing')]),
        ([DENY, policy({'matchLabels': {'app': 'wbe'}}, types=['Egress'])], [('P2', 'spec.podSelector', 'selects-nothing')])],
    'a policy whose label stands in another namespace only': [
        ([DENY, policy({'matchLabels': {'app': 'elsewhere'}}, ingress=[rule(POD)])],
         [('P2', 'spec.podSelector', 'selects-nothing')])],
    'several faults in one policy': [
        ([policy({'matchLabels': {'app': 'wbe'}}, ingress=[rule(NS, POD, ports=None), {}])],
         [NO_DENY, ('P1', 'spec.ingress[0]', 'no-ports'), ('P1', 'spec.ingress[0]', 'split-peer'),
          ('P1', 'spec.ingress[1]', 'no-ports'), ('P1', 'spec.podSelector', 'selects-nothing')])],
}
SAMPLE = [('NetworkPolicy/portal/web-in', 'spec.ingress[0]', 'no-ports'),
          ('NetworkPolicy/portal/web-in', 'spec.podSelector', 'selects-nothing'),
          ('NetworkPolicy/research/db-from-backup', 'spec.ingress[1]', 'split-peer'),
          ('Namespace/portal', 'metadata.name', 'no-default-deny')]


def run(path):
    """Run the answer in isolated mode, as Mission 24 does, with one file name as its only argument."""
    try:
        return subprocess.run([sys.executable, '-I', ANSWER, path], capture_output=True, text=True, timeout=10)
    except subprocess.TimeoutExpired:
        sys.exit('FAIL  %s did not finish in 10 seconds: look for a loop that never ends' % ANSWER)


def judge(path, want):
    """Run the answer on one file and say what kind of fault there is, or return an empty text."""
    r, want = run(path), sorted(want)
    if r.returncode:
        return 'exit status %d. Its last message: %s' % (r.returncode, (r.stderr.strip().split('\n')[-1] or 'none')[:90])
    try:
        got = [(f['object'], f['path'], f['rule']) for f in json.loads(r.stdout)['findings']]
    except (ValueError, KeyError, TypeError):
        return 'the output is not one JSON object in the form of the specification: %r' % r.stdout[:60]
    for name, more, less in (('MISSED', want, got), ('REPORTED WITHOUT REASON', got, want)):
        rules = sorted({str(f[2]) for f in more if f not in less})
        if rules:
            return '%s, or with another object or path: %s' % (name, ', '.join(rules))
    if len(got) != len(want):
        return 'the same finding is reported more than once'
    return '' if got == want else 'the right findings in the wrong order'


def build(rnd, tests):
    """A file with one new namespace for each test, and the findings it must give."""
    docs, want = [], []
    for ns, (specs, findings) in zip(rnd.sample(range(100, 999), len(tests)), tests):
        ns, names = 'ns-%d' % ns, ['pol-%d' % n for n in rnd.sample(range(100, 999), len(specs))]
        docs.append({'kind': 'Namespace', 'metadata': {'name': ns}})
        for kind, app, tier in (('Deployment', 'web', 'front'), ('Deployment', 'jobs', 'back'), ('StatefulSet', 'wbe', 'back')):
            docs.append({'kind': kind, 'metadata': {'namespace': ns, 'name': 'run-' + app},
                         'spec': {'template': {'metadata': {'labels': {'app': app, 'tier': tier}}}}})
        docs += [{'kind': 'NetworkPolicy', 'metadata': {'namespace': ns, 'name': n}, 'spec': s} for n, s in zip(names, specs)]
        where = {'NAMESPACE': 'Namespace/' + ns,
                 **{'P%d' % (i + 1): 'NetworkPolicy/%s/%s' % (ns, n) for i, n in enumerate(names)}}
        want += [(where[o], path, r) for o, path, r in findings]
    docs.append({'kind': 'Deployment', 'metadata': {'namespace': 'other', 'name': 'e'},
                 'spec': {'template': {'metadata': {'labels': {'app': 'elsewhere'}}}}})
    rnd.shuffle(docs)
    return docs, want


def main():
    if not os.path.isfile(ANSWER):
        sys.exit('FAIL  there is no %s in this folder yet' % ANSWER)
    rnd, results, tmp = random.Random('own-24.4'), {}, tempfile.TemporaryDirectory()
    path = os.path.join(tmp.name, 'input.yaml')

    def case(name, docs, want):
        with open(path, 'w') as f:
            yaml.Dumper.ignore_aliases = lambda *a: True
            yaml.dump_all(docs, f, Dumper=yaml.Dumper)
        results[name] = results.get(name) or judge(path, want)

    results['cluster-net.yaml, the sample'] = judge('cluster-net.yaml', SAMPLE)
    for name, tests in CASES.items():
        for test in tests:
            case(name, *build(rnd, [test]))
    everything = [t for tests in CASES.values() for t in tests]
    for _ in range(5):
        case('many namespaces at once, in any order', *build(rnd, rnd.choices(everything, k=12)))
    docs, want = build(rnd, [everything[0], everything[3]])
    case('an empty document and other kinds in between', [None, {'kind': 'Service', 'metadata': {'name': 's'}}] + docs, want)
    lone = [{'kind': 'NetworkPolicy', 'metadata': {'namespace': 'lone', 'name': n}, 'spec': s}
            for n, s in (('p', GOOD), ('deny', DENY))]
    case('a policy whose namespace has no Namespace object in the file', docs + lone,
         want + [('NetworkPolicy/lone/p', 'spec.podSelector', 'selects-nothing')])
    with open(path, 'w') as f:
        f.write('kind: [Namespace\n---\n')
    for bad, kind in ((path, 'is not YAML'), (path + '.none', 'does not exist')):
        r = run(bad)
        results['a file that ' + kind] = (
            'the exit status must be 2, got %d' % r.returncode if r.returncode != 2 else
            'something was printed to standard output' if r.stdout.strip() else
            'one plain message belongs on standard error' if not r.stderr.strip() or 'Traceback' in r.stderr else '')
    for name, fault in results.items():
        print('FAIL  %s: %s' % (name, fault) if fault else 'PASS  ' + name)
    good = sum(not f for f in results.values())
    print('%d of %d passed' % (good, len(results)))
    sys.exit(good != len(results))


main()
PY
```

Run the checker once before you have written a line. Then write `review_net.py` and run it until everything passes:

**Linux**

```bash
# Go to your folder
cd ~/m24own
# Run the checker against your review_net.py
python3 check_review.py
```

Expected: the first run prints `FAIL  there is no review_net.py in this folder yet`. After that you see one line for each case. The checker builds its own namespaces with new names, so an answer that only knows the sample fails. When your program is right, the last line is `16 of 16 passed`.

If it differs: `MISSED` names a rule your program should have reported, `REPORTED WITHOUT REASON` one that it should not have; an object or path that is spelled in another way counts as both. If nearly every case says `exit status 1`, run `python3 review_net.py cluster-net.yaml` yourself and read the whole error. If only "many namespaces at once" fails, your program may compare a policy with a Deployment that it hasn't read yet: collect all objects first, then ask the rules. If the file that is not YAML gives a long error, find out with `python3 -c 'import yaml; help(yaml.YAMLError)'` which kind of error PyYAML raises; it isn't the one that `json` raises.

## Summary

- Pods accept all traffic until a NetworkPolicy selects them; then only allowed traffic gets through, and only if the network plugin enforces policies.
- Default deny isolates a namespace's own services from each other too; write every needed path.
- Admission controllers check requests before they are stored; Pod Security Admission enforces, warns or audits against the Pod Security Standards per namespace.
- Kubernetes Secrets are base64, not encrypted, by default; use encryption at rest, narrow RBAC and an external store.
- Admit only images pinned by digest and signed by a trusted build key.
- cosign signs a digest with a key and verifies both; keep practice signatures out of the public transparency log.
- The audit log records who did what through the API, but only when the server has an audit policy; runtime visibility covers what containers do outside it. A password that was read must be replaced, and its use shows only in the system it opens.
- Keep every component on a supported minor version and within the documented skew.

### Key terms

- **Network policy:** a Kubernetes object that selects Pods by label and lists the inbound and outbound traffic allowed for them.
- **Admission controller:** code in the Kubernetes API server that sees a request after authentication and authorization and can change or reject it before it is stored.
- **Pod Security Standards:** three documented Pod security profiles (Privileged, Baseline and Restricted) that Pod Security Admission can apply per namespace.
- **Image signature:** a digital signature over an image's manifest digest, made with a trusted build key, checked before the image is allowed to run.
- **Kubernetes audit log:** the API server's chronological record of requests: who, what, which object, from where and with what result. Without an audit policy file it stays empty.
- **Version skew:** the difference in version between components of one cluster, limited by the Kubernetes skew policy.

## Check your answers

1. **Default deny selected it.** `default-deny-ingress` has an empty Pod selector, so it selected every Pod in `research`, including `research-db`, which made it isolated for ingress. Only `research-api` had an allow rule, so nothing was allowed to reach the database, not even the API.
2. **The network plugin does not enforce NetworkPolicy.** The documentation says a NetworkPolicy has no effect without a controller that implements it.
3. **It passed the enforced level.** The namespace enforces baseline and only warns on restricted. An empty security context violates restricted but not baseline, so the Pods are admitted with a warning.
4. **Unencrypted storage and Pod creation.** Secrets are stored unencrypted in etcd by default, readable by anyone with API or etcd access, and anyone who can create a Pod in the namespace can read any Secret in it.
5. **A tag has no fixed content to verify.** A signature covers one digest. A tag can point to a different manifest after any push, so the admission step requires a digest first.
6. **`user` and `sourceIPs`.** `user.username` was `system:serviceaccount:portal:portal-export` and `sourceIPs` was `10.244.1.17`, an address inside the cluster's Pod network rather than an administrator's workstation. **Replace `research-db`'s password, and look for its use in the database's own log.** The read succeeded, so the intruder has the value. The same goes for the other Secrets in `research`, because the `list` returned them all, and signing in to the database with it never touches the Kubernetes API.
7. **Anything that does not call the API.** For example starting a shell inside the container, writing a file, or connecting straight to `research-db` over the network.
8. **It no longer gets fixes.** Skew only says the components can work together. Version 1.34 reached end of life on October 27, 2026, so security fixes for it have stopped.

**Try it answers.**

1. The run printed `research/research-api  -> research/research-db 5432  allowed` while both portal Pods stayed `blocked`. **The new policy selects only `research-db` and allows only `research-api` on 5432.** A `podSelector` peer without a namespace selector matches Pods in the policy's own namespace, so it cannot open the database to `portal`.
2. The run printed `REJECTED pods by enforce=baseline: hostPath volume`. **No.** Every container setting was restricted-clean, but Baseline forbids hostPath volumes, so the Pods are rejected. Collect the logs another way, for example from the node's log agent: Kubernetes' logging documentation lists a node-level logging agent that runs on every node as a common approach, and that agent is the platform team's own reviewed workload, not part of this job.
3. The run printed `REJECT ... no valid signature from a trusted key`. **No.** Anyone can sign anything; what matters is whose key. The attacker's signature verifies against the attacker's key, which is not in `trusted.json`, so the check fails.
4. **One alert, two worth a ticket, one expected.** The alert is portal-export reading `portal/portal-db`. It is the account whose token was used the night before, from the same address, and it gets its password from a mounted file, so it has no reason to ask the API. The 200 shows that its access was still open: somebody still has a working token, and a binding still allows the read. The address is the old Pod's, so the intruder may still be running code there. Steps 2 and 3 of the response weren't finished. Escalate it at once, stop that Pod, close both, and replace `portal-db`'s password. Passwords replaced since the first night may have been read again, so check, and replace those once more. research-sync's request into portal is flagged CROSS-NAMESPACE and was refused with 403: nothing was read, but find out why a research service account reached into another team's namespace. Link that ticket to this case, because the Secrets of `research` were read the night before. The anonymous `/version` request from 198.51.100.23 succeeded: not a breach, but a second outside address can reach the API server, which is an exposure finding: limit who can reach it. cert-renewer reading `platform/cert-renewer-key` is expected: a documented need, its own namespace, one named Secret and its usual address.
5. **Reject the plan as written.** node-a's kubelet (1.37.2) would be newer than the API server (1.36.6), and the skew policy says a kubelet must never be newer. The rule is broken today already: the API server still runs 1.35.9. node-c breaks the other rule, because 1.31 is four minors behind. `kubectl` 1.37.1 is two minors ahead, and node-b's 1.34 stopped getting fixes on October 27, 2026. So the order starts before the API server moves:

   - First, rebuild node-c with a kubelet on the API server's minor version, 1.35. Then do the same for node-b. Use `kubectl` 1.36 from now on: it is within one minor of 1.35, 1.36 and 1.37.
   - Second, check that node-b and node-c can carry node-a's Pods, then drain node-a and remove it from the cluster. Draining alone moves the Pods, but the newer kubelet stays. Take out one node at a time.
   - Third, bring the API server to the newest 1.35 patch, then to 1.36, then to 1.37. It may not skip a minor. At each minor, move the controller manager and the scheduler right after it.
   - Last, join node-a again once the API server runs 1.37. Then drain node-b and node-c one at a time and move their kubelets to 1.37 too. The plan would have left them on 1.35, which ends on February 28, 2027.

   A sample note: "Reject the January plan: node-a's kubelet 1.37.2 would be newer than the 1.36.6 API server, which the Kubernetes skew policy does not allow, and it is newer than today's 1.35.9 already. Rebuild node-c and then node-b on 1.35, and take node-a out of the cluster. Use `kubectl` 1.36 for the whole upgrade. Then move the API server one minor at a time to 1.37, and the kubelets after it. `skew.py` compared version numbers from an inventory; it cannot show that the inventory matches the real nodes, that the nodes have the newest patch, or that the workloads keep running after the upgrade."
6. **Version 1 alerted on a documented job reading its own Secret.** The run printed `FAIL  negative FAKE-0104  system:serviceaccount:platform:cert-renewer  get  platform  200` and `1 failed`: the read that Part 4 called expected. Version 2 filters out that one account reading that one Secret and printed `0 failed`, and it still alerts on portal-export in both nights.

    A sample note: "sa-secrets-v2 passes its three positives and seven negatives, so its logic is right for these ten events. It is not ready for the shared cluster, because its filter knows one workload; any other service account that reads its own Secret would alert. It also cannot see someone who creates a Pod that mounts a Secret, so few accounts should be able to create Pods, and a second rule should watch who does. Next step: list which workloads need to read a Secret through the API, give each its own tested exception, then backtest on a day of the real audit log."

    The pass does not prove five things.

    - First, ten hand-written events test the rule's logic, not its fit to a real cluster's log; the loader did the flattening, and your SIEM's pipeline may name the fields differently.
    - Second, the filter names one workload. Every other service account that reads its own Secret alerts until someone writes an exception for it. That is the safe way to be wrong, but an alert that fires all day gets ignored, so list the real needs before you switch the rule on. And an exception is blind: if somebody steals cert-renewer's token and reads that one Secret, this rule stays silent.
    - Third, the rule tests neither `stage` nor `responseStatus.code`: on a log that holds more than one stage per request it may alert more than once, and it would alert on a refused read as well as a successful one. No sample here tests either.
    - Fourth, `get` and `list` are not the only verbs that return Secrets: [Kubernetes objects and access](24-03_kubernetes-basics.md) (Lesson 24.3) named `watch` among the verbs that read Secrets (the RBAC good practices page says list and watch reveal their contents), and neither version looks for it.
    - Fifth, somebody can get a Secret without ever asking for it. Whoever may create a Pod in a namespace can mount any Secret of that namespace into it. Under that account the log shows only a Pod or workload being created, and at the Metadata level not which Secret it mounts, because request bodies aren't kept. This rule never looks at those events. Let few accounts create Pods, and write a second rule that watches who does.

7. All 16 cases pass with this `review_net.py`:

```python
"""Report network policies that break Northstar's four rules for shared namespaces."""
import json
import sys
import yaml


def name_of(doc):
    meta = doc['metadata']
    return '/'.join([doc['kind']] + [meta[k] for k in ('namespace', 'name') if k in meta])


def is_default_deny(spec):
    return (not (spec['podSelector'] or {}).get('matchLabels') and 'Ingress' in spec.get('policyTypes', ['Ingress'])
            and not spec.get('ingress'))


def policy_findings(spec, pods):
    wanted = (spec['podSelector'] or {}).get('matchLabels') or {}
    if wanted and not any(wanted.items() <= labels.items() for labels in pods):
        yield 'spec.podSelector', 'selects-nothing'
    for i, rule in enumerate(spec.get('ingress') or []):
        if not rule.get('ports'):
            yield 'spec.ingress[%d]' % i, 'no-ports'
        peers = [set(peer) for peer in rule.get('from') or []]
        if {'namespaceSelector'} in peers and {'podSelector'} in peers:
            yield 'spec.ingress[%d]' % i, 'split-peer'


try:
    with open(sys.argv[1]) as f:
        docs = [d for d in yaml.safe_load_all(f) if d]
except (OSError, ValueError, yaml.YAMLError) as e:
    print('cannot read the manifests: %s' % e, file=sys.stderr)
    sys.exit(2)
pods, policies = {}, {}
for d in docs:
    if d['kind'] == 'Deployment':
        pods.setdefault(d['metadata']['namespace'], []).append(d['spec']['template']['metadata']['labels'])
    elif d['kind'] == 'NetworkPolicy':
        policies.setdefault(d['metadata']['namespace'], []).append(d)
found = [(name_of(d), 'metadata.name', 'no-default-deny') for d in docs if d['kind'] == 'Namespace'
         and not any(is_default_deny(p['spec']) for p in policies.get(d['metadata']['name'], []))]
for ns in policies:
    for p in policies[ns]:
        found += [(name_of(p), path, rule) for path, rule in policy_findings(p['spec'], pods.get(ns, []))]
print(json.dumps({'findings': [{'object': o, 'path': p, 'rule': r} for o, p, r in sorted(found)]}, indent=1))
```

**Collect first, then judge.** The objects come in any order, so the program sorts Deployments and policies by namespace before it asks a single rule. On the sample it reports four findings. `portal` has no default deny, and its policy `web-in` names `portal-wbe`, a typing error, so it protects nothing; it has no ports either. In `research`, the second rule of `db-from-backup` lets in every Pod of the platform team's namespaces, and every Pod labeled `backup` in `research` itself. One dash too many did that.

`split-peer` and `selects-nothing` are questions, not proof: someone may want both peers, and a policy may be written before its workload. A reviewer asks. What the program can't see stays out of its reach: whether the network plugin enforces policies at all, and what runs in the cluster but not in the file.

Another good answer uses `any(...)` loops or a small class for each object instead of the sets; `{'podSelector'}` as a set of the peer's keys is only the shortest way to say "this key and no other". The common wrong answer takes a policy with an empty `podSelector` as default deny without looking at its rules. Policies add up, so a policy that selects everybody and then lets somebody in is no default deny by itself. The second one forgets `policyTypes: [Egress]`, which leaves ingress open.

## Sources and further reading

Sources checked as of November 19, 2026 (Module 24 review; first checked November 7, 2026); the anonymous-request and default-role facts on November 8, 2026; the Pod-creation path to Secrets again on January 1, 2027. The manifests, policies, events, keys and inventory are made-up teaching data; the evaluators are teaching models, not Kubernetes.

- BleepingComputer, Catalin Cimpanu, [Tesla Internal Servers Infected with Cryptocurrency Miner](https://www.bleepingcomputer.com/news/security/tesla-internal-servers-infected-with-cryptocurrency-miner/) (February 20, 2018): RedLock's findings (console without a password, AWS credentials in a pod, Monero mining, evasion steps) and Tesla's statement.
- Kubernetes documentation, [Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/): non-isolated by default, isolation per direction, additive rules, peer selectors, enforcement depending on the network plugin, and default deny.
- Kubernetes API reference, [NetworkPolicy](https://kubernetes.io/docs/reference/kubernetes-api/policy-resources/network-policy-v1/): an ingress rule whose `from` list is empty or missing matches all sources, one whose `ports` list is empty or missing matches all ports, and a `namespaceSelector` that is present but empty selects all namespaces.
- Kubernetes documentation, [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/): the three profiles and the Baseline and Restricted controls used in `pss.py`.
- Kubernetes documentation, [Pod Security Admission](https://kubernetes.io/docs/concepts/security/pod-security-admission/): the enforce, audit and warn modes, the namespace labels and how workload objects are treated.
- Kubernetes documentation, [Controlling Access to the Kubernetes API](https://kubernetes.io/docs/concepts/security/controlling-access/): where admission control sits after authentication and authorization.
- Kubernetes documentation, [Authenticating](https://kubernetes.io/docs/reference/access-authn-authz/authentication/): requests with no credential are anonymous (`system:anonymous`, group `system:unauthenticated`) and go on to authorization.
- Kubernetes documentation, [Using RBAC Authorization](https://kubernetes.io/docs/reference/access-authn-authz/rbac/): the default ClusterRole `system:public-info-viewer`, bound to `system:authenticated` and `system:unauthenticated`, gives read-only access to non-sensitive information about the cluster.
- Kubernetes documentation, [Secrets](https://kubernetes.io/docs/concepts/configuration/secret/): Secrets unencrypted in etcd by default, the Pod-creation path to reading them, the recommended steps and base64 as "obscured but not secret."
- Sigstore, [cosign releases](https://github.com/sigstore/cosign/releases) (v3.1.4, marked Latest, released October 20, 2026; checked November 19, 2026 through WebFetch, a summary of the page): the release binary, checksum file and per-binary Sigstore bundles. v3.1.4 deprecates the `--use-signing-config` flag.
- Sigstore, [cosign CHANGELOG](https://github.com/sigstore/cosign/blob/main/CHANGELOG.md): v3.0.0 makes the new bundle format the default and fetches service URLs from a signing config; the v3.0.1 and v3.0.2 notes say `--bundle` moved from optional to required in v3; v3.0.3 deprecates the `--tlog-upload` flag, which is why the lab passes a `--signing-config` file instead.
- Sigstore, [cosign signing-config create](https://github.com/sigstore/cosign/blob/main/doc/cosign_signing-config_create.md) and [cosign verify-blob](https://github.com/sigstore/cosign/blob/main/doc/cosign_verify-blob.md): services are added only by flags or `--with-default-services`; `--insecure-ignore-tlog`, `--certificate-identity` and `--certificate-oidc-issuer`.
- Sigstore documentation, [Installation](https://docs.sigstore.dev/cosign/system_config/installation/) ("Verifying Cosign Releases") and [Overview](https://docs.sigstore.dev/cosign/signing/overview/): how to verify a cosign release by its signature, and keyless signing with Fulcio's short-lived certificates and Rekor.
- Ubuntu, [package search for cosign](https://packages.ubuntu.com/search?keywords=cosign&searchon=names&suite=all&section=all) (checked January 2, 2027): a `cosign` package exists from 26.04 on (2.6.2 in 26.04, 3.1.1 in 26.10), none for 24.04.
- Kubernetes documentation, [Encrypting Confidential Data at Rest](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/): the EncryptionConfiguration file, `--encryption-provider-config`, the providers and `identity` as the default that does not encrypt.
- Kubernetes documentation, [Admission Control in Kubernetes](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/): admission applies to requests that create, delete or modify objects and to connect requests such as a connection to a Pod through the API server's proxy, never to reads.
- Kubernetes documentation, [Managing Service Accounts](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/) (read January 1, 2027): a token ends with the Pod it is bound to or with its service account; no other mechanism invalidates a token from the TokenRequest API.
- Kubernetes documentation, [Auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/) and [kube-apiserver Audit Configuration (v1)](https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/): audit levels, the JSON lines log backend and the Event fields.
- Kubernetes, [Version Skew Policy](https://kubernetes.io/releases/version-skew-policy/): the three supported minor versions, about one year of patches, kubelet and kubectl skew.
- Kubernetes website source, [releases schedule data](https://github.com/kubernetes/website/blob/main/data/releases/schedule.yaml) (re-read December 23, 2026): release, end-of-life and maintenance dates for 1.34 to 1.38, and patch target dates (1.35.10 on October 13, 2026).
- Kubernetes, [release pointer for 1.35](https://dl.k8s.io/release/stable-1.35.txt) (read November 19, 2026): `v1.35.10`, the newest 1.35 patch release.
- Kubernetes documentation, [Logging Architecture](https://kubernetes.io/docs/concepts/cluster-administration/logging/): a node-level logging agent that runs on every node, one of the common approaches to cluster-level logging.
- SigmaHQ rule repository, [Kubernetes Secrets Enumeration](https://github.com/SigmaHQ/sigma/blob/master/rules/application/kubernetes/audit/kubernetes_audit_secrets_enumeration.yml) (rule dated March 26, 2024) and [Kubernetes Unauthorized or Unauthenticated Access](https://github.com/SigmaHQ/sigma/blob/master/rules/application/kubernetes/audit/kubernetes_audit_unauthorized_unauthenticated_actions.yml) (rule dated April 12, 2024), both read November 14, 2026: the `product: kubernetes` and `service: audit` log source (some rules in the folder also set `category: application`) and the dotted `objectRef.resource` and `responseStatus.code` field names.
- SigmaHQ, [pySigma-backend-sqlite](https://github.com/SigmaHQ/pySigma-backend-sqlite) and [sigma-cli](https://github.com/SigmaHQ/sigma-cli): Try it Part 6 ran version 2.1.1 of the backend with sigma-cli 4.0.1 and pySigma 2.1.0 on November 14, 2026.

---

Previous: [Kubernetes objects and access](24-03_kubernetes-basics.md) (Lesson 24.3)

[Module 24 overview](00_Module_overview.md)

Next: [Mission 24](99_Mission.md)
