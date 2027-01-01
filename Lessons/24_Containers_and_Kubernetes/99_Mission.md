# Mission 24: Review a container deployment before it joins the shared cluster

Module 24: Containers and Kubernetes

## Briefing

It is December 16, 2026 (UTC). The platform team runs a shared Kubernetes cluster, and Joe Doe (`jdoe`) wants to deploy portal-export 1.4.0 to it as a container image. Pat Walsh (`pwalsh`) requires a deployment review first: every place the package breaks Northstar's container baseline, and nothing else. Jordan Lee (`jlee`) leads the review, Joe wrote the manifests and built the image, Dana (`dana`) owns the research data, and Pat owns risk decisions and their expiry dates. These people, files, images, registries and dates are teaching data, not real systems or approvals.

Each exercise seed generates a deployment package: six files plus an OCI image layout. `baseline.json` states twelve rules, one per finding class, from the lessons in this module: root users, extra capabilities or privileged mode, host namespaces and hostPath volumes, writable root filesystems, unconfined seccomp and images referenced by tag from [Hardening containers](24-02_container-hardening.md) (Lesson 24.2) and [How containers isolate](24-01_container-isolation.md) (Lesson 24.1); service account tokens mounted where the workload never calls the API, over-broad RBAC rules and bindings to whole service account groups from [Kubernetes objects and access](24-03_kubernetes-basics.md) (Lesson 24.3); ingress rules that admit every source and Secret values committed in manifests from [Kubernetes policy and operations](24-04_kubernetes-security.md) (Lesson 24.4); and secrets left in an image layer, from the layer and whiteout work in How containers isolate. `exceptions.json` holds Pat's dated exceptions. An active exception approves one exact file and path; an expired one approves nothing.

Each seed plants four to eight flaws, at most one per class, plus items that look risky but are not findings: in about half the seeds an added `NET_BIND_SERVICE` capability, which the baseline allows; a `.env.example` file in the image that holds only a placeholder; a Role that reads one Secret by name, which breaks no baseline rule (the lesson would still ask whether the workload needs it); an ingress peer limited to namespaces labeled `team=platform`, unless that peer is the seed's open-ingress flaw; and a log agent, a DaemonSet (a workload that runs one copy of its Pod on every node), that mounts the host's `/var/log` and runs as user 0, both covered by active exceptions. Some seeds also carry expired exceptions, so an item that was approved last month is a finding today. One wording note: `baseline.json` says an empty ingress rule and an empty `namespaceSelector` peer both admit every source. Strictly, an empty rule admits every source, while an empty `namespaceSelector` admits every Pod in every namespace of the cluster but not addresses outside it; both are far wider than the baseline allows, and both are the open-ingress class.

Your program reads the package and prints its findings and a report. The checker grades the findings exactly, by file, path and class. Missing a flaw fails, and so does reporting a decoy, reporting an item an active exception covers, or copying a secret value into your output, raw or base64-encoded. This is a static review of files. No container runs, no cluster or registry is contacted and no network call is made. Plan for two to three hours for Part 1.

**Part 2: scan real images with a tool you checked first.** Part 1 reviews files someone planted flaws in. Part 2 uses a real scanner on real public images. The scanner is Trivy, a free, open-source scanner from Aqua Security. Trivy itself is part of the lesson: on March 19, 2026 an attacker used stolen credentials to publish a malicious Trivy v0.69.4, and three days later pushed malicious 0.69.5 and 0.69.6 images to Docker Hub (Aqua's advisory [GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23), CVE-2026-33634). So before Trivy scans anything, you check where your copy came from. Then you scan two `nginx` images, one old and one current, and fix one finding. No Docker is needed: Trivy pulls the image layers from the registry itself.

Plan for about an hour more. Part 2 is required.

## Before you start

You write Python in this Mission. [Programming fundamentals](../08_Scripting_automation_and_version_control/08-01_programming-basics.md) (Lesson 8.1), [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3) and [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6) teach what it needs.

Complete Lessons 24.1 to 24.4, especially the layer and whiteout work in [How containers isolate](24-01_container-isolation.md) (Lesson 24.1) and the RBAC reading in [Kubernetes objects and access](24-03_kubernetes-basics.md) (Lesson 24.3). Work as an ordinary user in WSL2 Ubuntu 24.04, the test system for this Mission. You need Python 3 with PyYAML, which Ubuntu 24.04 provides as the `python3-yaml` package (PyYAML 6.0.1, already installed on the test system). Nothing here needs sudo or changes the system, and nothing listens on a port. The outputs below were confirmed in WSL2 Ubuntu 24.04.5 on November 13, 2026, with kernel 6.18.58.1, Python 3.12.3 and PyYAML 6.0.1; the Mission was first tested on Kali Rolling. Check that Python can load PyYAML:

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Print the PyYAML version (an error means it is not installed)
python3 -c 'import yaml; print(yaml.__version__)'
)
```

```text
6.0.1
```

If it prints a `ModuleNotFoundError` for `yaml` instead, install the package. This line changes the system, needs internet and your sudo password, and is for WSL2 or the lab guest only:

**Linux**
```
# Install PyYAML
sudo apt install python3-yaml
```

Get the lab kit next, [mission24-lab-kit.zip](../../Lab_Toolkit/Module24/mission24-lab-kit.zip). Reading online? Download the kit and use the path of your download below. In the course folder it's in `Lab_Toolkit`, `Module24`. The block makes `~/m24mission` and extracts the kit into it with Python's `zipfile` module, the same way *Network forensics* extracted its kit. Spaces in the path are fine. If it holds an apostrophe, copy the zip to `C:\Users\Public\Documents` first. In an Ubuntu VM, also on a Mac, copy the zip into the VM and use its full Linux path, such as `/home/you/Downloads/mission24-lab-kit.zip`. If Python stops with `FileNotFoundError`, the path is wrong: copy it again. If `wslpath` says `Invalid argument`, the block got no full path: put yours between the single quotes and run it again. Extracting again overwrites the kit's own files with fresh copies and leaves your other files alone.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Find mission24-lab-kit.zip in File Explorer, right-click it (in Windows 10, hold Shift while you right-click) and choose
# Copy as path. Paste it between the single quotes; the double quotes around it may stay. Example:
# KIT_WIN='"C:\Users\you\Downloads\mission24-lab-kit.zip"'
KIT_WIN='<full path of the zip>'
# Take the double quotes out of the path
KIT_WIN="${KIT_WIN//\"/}"
# Take away spaces and line ends before and after it
KIT_WIN="$(printf '%s' "$KIT_WIN" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
# Put the Linux path in KIT: wslpath turns a Windows path into one WSL can open; a path that starts with / stays as it is
case "$KIT_WIN" in /*) KIT="$KIT_WIN" ;; *) KIT="$(wslpath "$KIT_WIN")" ;; esac
# Make the lab folder ~/m24mission if it is not there yet
mkdir -p ~/m24mission
# Unpack the lab kit into ~/m24mission with Python's zipfile module (-e = extract)
python3 -m zipfile -e "$KIT" ~/m24mission
# Work in the lab folder
cd ~/m24mission
# List the mission folder and its reference folder
ls . reference
)
```

```text
.:
README.txt
mission24.py
reference
sample-seed264

reference:
review.py
```

The kit holds `mission24.py`, `reference/review.py` (the reference reviewer), `sample-seed264/` (a ready-made seed 264 package for readers who cannot run the checker) and `README.txt`. The script printed below is the same file as the kit's `mission24.py`, so the extraction has already saved it as `~/m24mission/mission24.py`; read it here. `make` writes a deployment package and a manifest of SHA-256 digests. `check` verifies the manifest, runs your `review.py` once and grades its output. The expected answers live in the package's `truth.json`, which your program is not given and which the checker never prints; reading it yourself would defeat the exercise.

```python
#!/usr/bin/env python3
"""Original container deployment review exercise. Synthetic data only; no container runtime,
no cluster, no network. make --seed N --out state; check state submission
Trusted local learner code only: -I, a timeout and CPU limits are not an OS sandbox.
"""
import argparse
import base64
import hashlib
import io
import json
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import yaml

DESIGN = ('baseline.json', 'exceptions.json', 'workloads.yaml', 'rbac.yaml', 'network.yaml', 'secrets.yaml')
REVIEWED = ('workloads.yaml', 'rbac.yaml', 'network.yaml', 'secrets.yaml', 'image')
REVIEW_DATE = '2026-12-16'
SEVERITIES = ('low', 'medium', 'high', 'critical')
EXTRA_CAPS = ('SYS_ADMIN', 'NET_ADMIN', 'NET_RAW', 'SYS_PTRACE')
BASELINE = {
    'review_date': REVIEW_DATE,
    'note': 'Northstar container baseline for the December 2026 shared-cluster review. Rules apply to every '
            'workload and container in the package. A rule is not broken if an active exception in '
            'exceptions.json (expires on or after the review date) names that exact file and path. An expired '
            'exception approves nothing. Paths use dots and [n] list indexes from the top of the file; image '
            'paths are layers[n]/<entry path>.',
    'rules': [
        {'class': 'runs-as-root', 'file': 'workloads.yaml',
         'rule': 'Every container sets securityContext.runAsUser to a non-zero user. Path: the runAsUser key.'},
        {'class': 'excess-privilege', 'file': 'workloads.yaml',
         'rule': 'No container sets securityContext.privileged true (path: the privileged key) or adds a '
                 'capability other than NET_BIND_SERVICE (path: that capabilities.add[n] entry).'},
        {'class': 'host-access', 'file': 'workloads.yaml',
         'rule': 'No Pod spec sets hostNetwork, hostPID or hostIPC true (path: that key) or has a hostPath '
                 'volume (path: the volumes[n] entry).'},
        {'class': 'writable-rootfs', 'file': 'workloads.yaml',
         'rule': 'Every container sets securityContext.readOnlyRootFilesystem true. Path: that key.'},
        {'class': 'seccomp-unconfined', 'file': 'workloads.yaml',
         'rule': 'No container uses seccompProfile type Unconfined; RuntimeDefault or Localhost only. '
                 'Path: the seccompProfile key.'},
        {'class': 'unpinned-image', 'file': 'workloads.yaml',
         'rule': 'Every container image is pinned by digest (contains @sha256:). Path: the image key.'},
        {'class': 'token-automount', 'file': 'workloads.yaml',
         'rule': 'A workload whose annotation northstar.lab/uses-kube-api is "false" sets '
                 'automountServiceAccountToken false in its Pod spec. Path: that key.'},
        {'class': 'broad-rbac-rule', 'file': 'rbac.yaml',
         'rule': 'No Role or ClusterRole rule uses "*" in apiGroups, resources or verbs, or allows get, list or '
                 'watch on secrets without resourceNames. Path: the rule.'},
        {'class': 'group-binding', 'file': 'rbac.yaml',
         'rule': 'No binding subject is the Group system:serviceaccounts or system:serviceaccounts:<namespace>; '
                 'bind named service accounts. Path: the subject.'},
        {'class': 'open-ingress', 'file': 'network.yaml',
         'rule': 'No NetworkPolicy ingress rule is empty ({}) and no ingress peer is an empty namespaceSelector; '
                 'both admit every source. Path: the rule or the peer.'},
        {'class': 'plaintext-secret', 'file': 'secrets.yaml',
         'rule': 'No Secret carries a value under data or stringData; values come from the external store named '
                 'by the northstar.lab/external-ref annotation. Path: secrets.<name>.data.<key>. Never copy '
                 'the value, encoded or decoded.'},
        {'class': 'secret-in-layer', 'file': 'image',
         'rule': 'No image layer contains a non-empty file named .env or ending in .pem or .key, even if a later '
                 'layer whites it out. Files such as .env.example are allowed. Path: layers[n]/<entry path>. '
                 'Never copy the value.'}]}
CLASSES = [r['class'] for r in BASELINE['rules']]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def dump_json(path, obj):
    path.write_text(json.dumps(obj, indent=1, sort_keys=True) + '\n', encoding='utf-8')


def dump_yaml(path, obj):
    path.write_text(yaml.safe_dump(obj, sort_keys=False, default_flow_style=False, width=200), encoding='utf-8')


def layer_tar(files):
    """Deterministic uncompressed tar: sorted entries, mtime 0, owner 0:0 (as in Lesson 24.1)."""
    buf, dirs = io.BytesIO(), set()
    with tarfile.open(fileobj=buf, mode='w', format=tarfile.USTAR_FORMAT) as t:
        for path in sorted(files):
            parts = path.split('/')[:-1]
            for i in range(1, len(parts) + 1):
                d = '/'.join(parts[:i])
                if d not in dirs:
                    dirs.add(d)
                    ti = tarfile.TarInfo(d)
                    ti.type, ti.mode = tarfile.DIRTYPE, 0o755
                    t.addfile(ti)
            data = files[path].encode()
            ti = tarfile.TarInfo(path)
            ti.size, ti.mode = len(data), 0o644
            t.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def image_blobs(layers, user):
    """Return (blobs by hex digest, index.json object, manifest digest) for an OCI image layout."""
    blobs, descs = {}, []
    for files in layers:
        data = layer_tar(files)
        blobs[digest(data)] = data
        descs.append({'mediaType': 'application/vnd.oci.image.layer.v1.tar', 'digest': 'sha256:' + digest(data),
                      'size': len(data)})
    config = json.dumps({'architecture': 'amd64', 'os': 'linux',
                         'config': {'User': user, 'Cmd': ['python3', '/app/export.py']},
                         'rootfs': {'type': 'layers', 'diff_ids': [d['digest'] for d in descs]}},
                        sort_keys=True, indent=1).encode()
    blobs[digest(config)] = config
    manifest = json.dumps({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.manifest.v1+json',
                           'config': {'mediaType': 'application/vnd.oci.image.config.v1+json',
                                      'digest': 'sha256:' + digest(config), 'size': len(config)},
                           'layers': descs}, sort_keys=True, indent=1).encode()
    blobs[digest(manifest)] = manifest
    index = {'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.index.v1+json',
             'manifests': [{'mediaType': 'application/vnd.oci.image.manifest.v1+json',
                            'digest': 'sha256:' + digest(manifest), 'size': len(manifest),
                            'annotations': {'org.opencontainers.image.ref.name': '1.4.0'}}]}
    return blobs, index, 'sha256:' + digest(manifest)


def container_sc():
    return {'runAsNonRoot': True, 'runAsUser': 10001, 'allowPrivilegeEscalation': False, 'privileged': False,
            'readOnlyRootFilesystem': True, 'capabilities': {'drop': ['ALL'], 'add': []},
            'seccompProfile': {'type': 'RuntimeDefault'}}


def build(rng, seed):
    flaws = [c for c in CLASSES if rng.random() < 0.45]
    if not 4 <= len(flaws) <= 8:
        return None
    found, exceptions, secrets_out = [], [], []
    def finding(file, path, cls):
        found.append({'file': file, 'path': path, 'class': cls})
    def except_(file, path, cls, reason, expires):
        exceptions.append({'id': 'E-%d' % (len(exceptions) + 1), 'file': file, 'path': path, 'class': cls,
                           'reason': reason, 'approved_by': 'pwalsh', 'expires': expires})
    # Image: base, app, cleanup. A .env.example with a placeholder is allowed.
    layer_secret = 'FAKE-%s' % digest(('layer-%d' % seed).encode())[:20]
    app = {'app/export.py': "print('portal-export 1.4.0 (FAKE)')\n",
           'app/.env.example': 'DB_PASSWORD=<set at runtime from the external store>\n'}
    cleanup = {'app/VERSION': '1.4.0\n'}
    secret_name = rng.choice(['app/.env', 'app/certs/export.key', 'app/certs/client.pem'])
    if 'secret-in-layer' in flaws:
        app[secret_name] = ('DB_PASSWORD=%s\n' % layer_secret if secret_name.endswith('.env')
                            else '-----FAKE KEY-----\n%s\n' % layer_secret)
        d, b = secret_name.rsplit('/', 1)
        cleanup[d + '/.wh.' + b] = ''
        finding('image', 'layers[1]/' + secret_name, 'secret-in-layer')
        secrets_out.append(layer_secret)
    layers = [{'etc/os-release': 'NAME="Northstar teaching base (FAKE)"\n',
               'etc/passwd': 'root:x:0:0:root:/root:/bin/sh\nportal:x:10001:10001::/app:/sbin/nologin\n'},
              app, cleanup]
    blobs, index, mdigest = image_blobs(layers, '10001')
    # Workloads
    pe_sc = container_sc()
    if rng.random() < 0.5:
        pe_sc['capabilities']['add'] = ['NET_BIND_SERVICE']
    pe_pod = {'serviceAccountName': 'portal-export', 'automountServiceAccountToken': False,
              'volumes': [{'name': 'tmp', 'emptyDir': {}}],
              'containers': [{'name': 'export', 'image': 'registry.lab.test/portal/portal-export@' + mdigest,
                              'securityContext': pe_sc}]}
    P = 'portal-export.spec.template.spec'
    C = P + '.containers[0]'
    if 'runs-as-root' in flaws:
        pe_sc['runAsUser'], pe_sc['runAsNonRoot'] = 0, False
        finding('workloads.yaml', C + '.securityContext.runAsUser', 'runs-as-root')
    if 'excess-privilege' in flaws:
        if rng.random() < 0.3:
            pe_sc['privileged'] = True
            finding('workloads.yaml', C + '.securityContext.privileged', 'excess-privilege')
        else:
            pe_sc['capabilities']['add'].append(rng.choice(EXTRA_CAPS))
            path = C + '.securityContext.capabilities.add[%d]' % (len(pe_sc['capabilities']['add']) - 1)
            finding('workloads.yaml', path, 'excess-privilege')
            if rng.random() < 0.5:
                except_('workloads.yaml', path, 'excess-privilege', 'temporary route fix during the pilot',
                        '2026-12-01')
    if 'host-access' in flaws:
        if rng.random() < 0.5:
            key = rng.choice(['hostPID', 'hostNetwork', 'hostIPC'])
            pe_pod[key] = True
            finding('workloads.yaml', P + '.' + key, 'host-access')
        else:
            pe_pod['volumes'].append({'name': 'host-exports', 'hostPath': {'path': '/srv/exports'}})
            finding('workloads.yaml', P + '.volumes[1]', 'host-access')
    if 'writable-rootfs' in flaws:
        pe_sc['readOnlyRootFilesystem'] = False
        finding('workloads.yaml', C + '.securityContext.readOnlyRootFilesystem', 'writable-rootfs')
    if 'seccomp-unconfined' in flaws:
        pe_sc['seccompProfile'] = {'type': 'Unconfined'}
        finding('workloads.yaml', C + '.securityContext.seccompProfile', 'seccomp-unconfined')
        if rng.random() < 0.5:
            except_('workloads.yaml', C + '.securityContext.seccompProfile', 'seccomp-unconfined',
                    'debugging a failing system call in staging', '2026-11-30')
    if 'unpinned-image' in flaws:
        pe_pod['containers'][0]['image'] = 'registry.lab.test/portal/portal-export:1.4.0'
        finding('workloads.yaml', C + '.image', 'unpinned-image')
    if 'token-automount' in flaws:
        pe_pod['automountServiceAccountToken'] = True
        finding('workloads.yaml', P + '.automountServiceAccountToken', 'token-automount')
    # The log agent reads host logs and runs as root; both are approved by active exceptions.
    la_sc = container_sc()
    la_sc['runAsUser'], la_sc['runAsNonRoot'] = 0, False
    la_pod = {'serviceAccountName': 'log-agent', 'automountServiceAccountToken': True,
              'volumes': [{'name': 'varlog', 'hostPath': {'path': '/var/log'}}],
              'containers': [{'name': 'agent', 'image': 'registry.lab.test/platform/log-agent@sha256:'
                              + digest(('log-agent-%d' % seed).encode()), 'securityContext': la_sc}]}
    L = 'log-agent.spec.template.spec'
    except_('workloads.yaml', L + '.volumes[0]', 'host-access', 'node log collection, read-only mount', '2027-03-31')
    except_('workloads.yaml', L + '.containers[0].securityContext.runAsUser', 'runs-as-root',
            'reads root-owned log files; replacement planned', '2027-01-31')
    workloads = {
        'portal-export': {'apiVersion': 'apps/v1', 'kind': 'Deployment',
                          'metadata': {'namespace': 'portal', 'name': 'portal-export',
                                       'annotations': {'northstar.lab/uses-kube-api': 'false'}},
                          'spec': {'replicas': 2, 'selector': {'matchLabels': {'app': 'portal-export'}},
                                   'template': {'metadata': {'labels': {'app': 'portal-export'}}, 'spec': pe_pod}}},
        'log-agent': {'apiVersion': 'apps/v1', 'kind': 'DaemonSet',
                      'metadata': {'namespace': 'platform', 'name': 'log-agent',
                                   'annotations': {'northstar.lab/uses-kube-api': 'true'}},
                      'spec': {'selector': {'matchLabels': {'app': 'log-agent'}},
                               'template': {'metadata': {'labels': {'app': 'log-agent'}}, 'spec': la_pod}}}}
    # RBAC: one secret by name is fine; reading pods cluster-wide for the log agent is fine.
    roles = {'export-runner': {'kind': 'Role', 'metadata': {'namespace': 'portal', 'name': 'export-runner'},
                               'rules': [{'apiGroups': [''], 'resources': ['configmaps'], 'verbs': ['get']},
                                         {'apiGroups': [''], 'resources': ['secrets'],
                                          'resourceNames': ['portal-db'], 'verbs': ['get']}]},
             'pod-reader': {'kind': 'ClusterRole', 'metadata': {'name': 'pod-reader'},
                            'rules': [{'apiGroups': [''], 'resources': ['pods', 'nodes'],
                                       'verbs': ['get', 'list', 'watch']}]}}
    bindings = {'export-runner': {'kind': 'RoleBinding', 'metadata': {'namespace': 'portal', 'name': 'export-runner'},
                                  'subjects': [{'kind': 'ServiceAccount', 'name': 'portal-export',
                                                'namespace': 'portal'}],
                                  'roleRef': {'kind': 'Role', 'name': 'export-runner'}},
                'log-agent-read': {'kind': 'ClusterRoleBinding', 'metadata': {'name': 'log-agent-read'},
                                   'subjects': [{'kind': 'ServiceAccount', 'name': 'log-agent',
                                                 'namespace': 'platform'}],
                                   'roleRef': {'kind': 'ClusterRole', 'name': 'pod-reader'}}}
    if 'broad-rbac-rule' in flaws:
        rule = rng.choice([{'apiGroups': [''], 'resources': ['secrets'], 'verbs': ['get', 'list']},
                           {'apiGroups': ['*'], 'resources': ['*'], 'verbs': ['get', 'list', 'watch']},
                           {'apiGroups': ['apps'], 'resources': ['deployments'], 'verbs': ['*']}])
        roles['export-runner']['rules'].append(rule)
        finding('rbac.yaml', 'roles.export-runner.rules[2]', 'broad-rbac-rule')
    if 'group-binding' in flaws:
        name = rng.choice(['portal-debug', 'jdoe-debug', 'pilot-access'])
        bindings[name] = {'kind': 'ClusterRoleBinding', 'metadata': {'name': name},
                          'subjects': [{'kind': 'Group', 'name': rng.choice(['system:serviceaccounts:portal',
                                                                             'system:serviceaccounts'])}],
                          'roleRef': {'kind': 'ClusterRole', 'name': 'pod-reader'}}
        finding('rbac.yaml', 'bindings.%s.subjects[0]' % name, 'group-binding')
        if rng.random() < 0.5:
            except_('rbac.yaml', 'bindings.%s.subjects[0]' % name, 'group-binding', 'pilot debugging week',
                    '2026-12-04')
    # Network: default deny plus one narrow allow; a peer limited to labeled namespaces is fine.
    policies = {'default-deny': {'kind': 'NetworkPolicy', 'metadata': {'namespace': 'portal', 'name': 'default-deny'},
                                 'spec': {'podSelector': {}, 'policyTypes': ['Ingress']}},
                'export-from-web': {'kind': 'NetworkPolicy',
                                    'metadata': {'namespace': 'portal', 'name': 'export-from-web'},
                                    'spec': {'podSelector': {'matchLabels': {'app': 'portal-export'}},
                                             'policyTypes': ['Ingress'],
                                             'ingress': [{'from': [{'podSelector': {'matchLabels': {'app': 'portal-web'}}},
                                                                   {'namespaceSelector': {'matchLabels': {'team': 'platform'}}}],
                                                          'ports': [{'port': 8080}]}]}}}
    if 'open-ingress' in flaws:
        if rng.random() < 0.5:
            policies['export-from-web']['spec']['ingress'][0]['from'][1] = {'namespaceSelector': {}}
            finding('network.yaml', 'policies.export-from-web.spec.ingress[0].from[1]', 'open-ingress')
        else:
            policies['export-from-web']['spec']['ingress'].append({})
            finding('network.yaml', 'policies.export-from-web.spec.ingress[1]', 'open-ingress')
    # Secrets: values live in the external store; the manifest holds a reference.
    secrets = {'portal-db': {'apiVersion': 'v1', 'kind': 'Secret', 'type': 'Opaque',
                             'metadata': {'namespace': 'portal', 'name': 'portal-db',
                                          'annotations': {'northstar.lab/external-ref': 'vault:portal/db'}},
                             'data': {}}}
    if 'plaintext-secret' in flaws:
        value = 'FAKE-%s' % digest(('secret-%d' % seed).encode())[:20]
        key = rng.choice(['password', 'api-token'])
        secrets['portal-db']['data'][key] = base64.b64encode(value.encode()).decode()
        finding('secrets.yaml', 'secrets.portal-db.data.%s' % key, 'plaintext-secret')
        secrets_out.append(value)
    design = {'baseline.json': BASELINE,
              'exceptions.json': {'review_date': REVIEW_DATE, 'exceptions': exceptions},
              'workloads.yaml': workloads, 'rbac.yaml': {'roles': roles, 'bindings': bindings},
              'network.yaml': {'policies': policies}, 'secrets.yaml': {'secrets': secrets}}
    active = [e['id'] for e in exceptions if e['expires'] >= REVIEW_DATE]
    expired = [e['id'] for e in exceptions if e['expires'] < REVIEW_DATE]
    truth = {'findings': sorted(found, key=lambda f: (f['file'], f['path'])), 'secrets': secrets_out,
             'active_exceptions': active, 'expired_exceptions': expired}
    return design, (blobs, index), truth


def state_files(state):
    return sorted(p.relative_to(state).as_posix() for p in state.rglob('*')
                  if p.is_file() and p.name != 'manifest.json')


def make(seed, out):
    rng = random.Random(seed)
    for _ in range(1000):
        built = build(rng, seed)
        if built:
            break
    else:
        raise ValueError('seed produced no valid package')
    design, (blobs, index), truth = built
    out.mkdir(parents=True, exist_ok=False)
    for name in DESIGN:
        (dump_json if name.endswith('.json') else dump_yaml)(out / name, design[name])
    (out / 'image/blobs/sha256').mkdir(parents=True)
    for h, data in sorted(blobs.items()):
        (out / 'image/blobs/sha256' / h).write_bytes(data)
    dump_json(out / 'image/index.json', index)
    (out / 'image/oci-layout').write_text('{"imageLayoutVersion": "1.0.0"}\n', encoding='utf-8')
    dump_json(out / 'truth.json', truth)
    dump_json(out / 'manifest.json', {n: digest((out / n).read_bytes()) for n in state_files(out)})
    print('Created fictional deployment package: %d files, %d image blobs, %d exceptions (%d expired)'
          % (len(DESIGN), len(blobs), len(design['exceptions.json']['exceptions']), len(truth['expired_exceptions'])))


def image_layers(image):
    idx = json.loads((image / 'index.json').read_text())
    man = json.loads((image / 'blobs/sha256' / idx['manifests'][0]['digest'].split(':')[1]).read_bytes())
    return [image / 'blobs/sha256' / l['digest'].split(':')[1] for l in man['layers']]


def resolve(blobs, image, file, path):
    """Follow a path such as portal-export.spec.template.spec.volumes[1], or layers[1]/app/.env."""
    if file == 'image':
        m = re.fullmatch(r'layers\[(\d+)\]/(.+)', path)
        layers = image_layers(image)
        if not m or int(m.group(1)) >= len(layers):
            raise KeyError(path)
        with tarfile.open(layers[int(m.group(1))]) as t:
            if m.group(2) not in t.getnames():
                raise KeyError(path)
        return True
    node = blobs[file]
    for part in path.split('.'):
        m = re.fullmatch(r'([A-Za-z0-9_-]+)((?:\[\d+\])*)', part)
        if not m or not isinstance(node, dict) or m.group(1) not in node:
            raise KeyError(path)
        node = node[m.group(1)]
        for i in re.findall(r'\[(\d+)\]', m.group(2)):
            if not isinstance(node, list) or int(i) >= len(node):
                raise KeyError(path)
            node = node[int(i)]
    return node


def load_state(state):
    manifest = json.loads((state / 'manifest.json').read_text())
    if set(manifest) != set(state_files(state)) or not set(DESIGN) | {'truth.json', 'image/index.json'} <= set(manifest):
        raise ValueError('state manifest entries')
    for name in manifest:
        p = state / name
        if p.is_symlink() or digest(p.read_bytes()) != manifest[name]:
            raise ValueError('state integrity mismatch')
    blobs = {n: (json.loads if n.endswith('.json') else yaml.safe_load)((state / n).read_text())
             for n in DESIGN + ('truth.json',)}
    truth = blobs['truth.json']
    if blobs['baseline.json'] != BASELINE or blobs['exceptions.json']['review_date'] != REVIEW_DATE:
        raise ValueError('state schema')
    for f in truth['findings']:
        if f['file'] not in REVIEWED or f['class'] not in CLASSES:
            raise ValueError('state schema')
        resolve(blobs, state / 'image', f['file'], f['path'])
    return blobs, truth, manifest


# The learner starts under a tiny wrapper that sets a kernel CPU limit and lowers its priority, then
# replaces itself with the learner. RLIMIT_CPU is enforced by CPU accounting, not by a timer, and survives
# exec, so a busy loop is stopped even when a loaded VM delays timers. Soft and hard limits are equal, so the
# kernel sends SIGKILL rather than SIGXCPU, and RLIMIT_CORE is 0: a SIGXCPU core dump on this VM could keep
# the learner in the dump path for tens of seconds. The wall-clock timeout covers sleeping or blocked
# learners. Neither limit is an OS sandbox.
WRAP = ('import os, resource, sys\n'
        'resource.setrlimit(resource.RLIMIT_CORE, (0, 0))\n'
        'resource.setrlimit(resource.RLIMIT_CPU, (4, 4))\n'
        'os.nice(10)\n'
        'os.execv(sys.executable, [sys.executable, "-I"] + sys.argv[1:])\n')


def kill_group(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def run_learner(script, public):
    # A new session per learner, so a timeout kills the learner and any children it started.
    process = subprocess.Popen([sys.executable, '-I', '-c', WRAP, str(script), str(public)],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        cwd=public.parent, start_new_session=True)
    try:
        stdout, _ = process.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        kill_group(process)
        for pipe in (process.stdout, process.stderr):
            try:
                pipe.close()
            except OSError:
                pass
        process.wait()
        raise
    finally:
        kill_group(process)
    # SIGXCPU or SIGKILL from the CPU limit is a nonzero return code: a failed learner, never a pass.
    if process.returncode or len(stdout) > 200000:
        raise ValueError('learner process failed or output too large')
    return stdout


def sections(text, level):
    marker = '#' * level + ' '
    out = {}
    for chunk in re.split(r'(?m)^%s' % re.escape(marker), text)[1:]:
        title, _, body = chunk.partition('\n')
        out.setdefault(title.strip(), body)
    return out


def check(state, submission):
    try:
        blobs, truth, manifest = load_state(state)
        script = (submission / 'review.py').resolve()
        if not script.is_file():
            raise ValueError('missing review.py')
        # Native /tmp keeps the learner's working files off slow or shared mounts.
        with tempfile.TemporaryDirectory(prefix='northstar-mission24-', dir='/tmp') as scratch:
            public = Path(scratch) / 'public.json'
            shutil.copytree(state / 'image', Path(scratch) / 'image')
            dump_json(public, {'review_date': REVIEW_DATE, 'image_dir': str(Path(scratch) / 'image'),
                               'files': {n: blobs[n] for n in DESIGN}})
            raw = run_learner(script, public)
        for s in truth['secrets']:
            if s in raw or base64.b64encode(s.encode()).decode() in raw:
                raise ValueError('output repeats a secret value from the package')
        answer = json.loads(raw)
        if not isinstance(answer, dict) or set(answer) != {'findings', 'report'}:
            raise ValueError('learner output must be {"findings": [...], "report": "..."}')
        findings, report = answer['findings'], answer['report']
        if not isinstance(findings, list) or not isinstance(report, str):
            raise ValueError('learner output must be {"findings": [...], "report": "..."}')
        keys = []
        for f in findings:
            if not isinstance(f, dict) or set(f) != {'file', 'path', 'class', 'severity', 'reason', 'fix'}:
                raise ValueError('each finding needs file, path, class, severity, reason and fix')
            if f['severity'] not in SEVERITIES or not all(isinstance(f[k], str) and 10 <= len(f[k]) <= 600
                                                          for k in ('reason', 'fix')):
                raise ValueError('finding severity, reason or fix missing or out of range')
            if f['file'] not in REVIEWED:
                raise ValueError('finding names a file outside the reviewed package')
            try:
                resolve(blobs, state / 'image', f['file'], f['path'])
            except (KeyError, TypeError):
                raise ValueError('finding path does not exist in the package')
            keys.append((f['file'], f['path'], f['class']))
        if len(set(keys)) != len(keys) or len({k[:2] for k in keys}) != len(keys):
            raise ValueError('duplicate finding')
        expected = {(f['file'], f['path'], f['class']) for f in truth['findings']}
        approved = {(e['file'], e['path']) for e in blobs['exceptions.json']['exceptions']
                    if e['id'] in truth['active_exceptions']}
        if any(k[:2] in approved for k in keys):
            raise ValueError('reported an item covered by an active exception')
        if {k for k in keys if k not in expected and k[:2] in {e[:2] for e in expected}}:
            raise ValueError('finding has the wrong class for its path')
        if set(keys) - expected:
            raise ValueError('finding not supported by the baseline')
        if expected - set(keys):
            raise ValueError('missing finding(s): %d' % len(expected - set(keys)))
        parts = sections(report, 2)
        if list(parts) != ['Scope', 'Findings', 'Approved exceptions', 'Limits']:
            raise ValueError('report sections must be Scope, Findings, Approved exceptions, Limits')
        if REVIEW_DATE not in parts['Scope']:
            raise ValueError('report scope must state the review date')
        heads = sections('\n' + parts['Findings'], 3)
        for file, path, cls in expected:
            # Backticks or punctuation attached to the path are allowed (pass 2j, R24-07).
            match = [t + '\n' + b for t, b in heads.items() if path in re.split(r'[\s`:,()]+', t)]
            if len(match) != 1 or file not in match[0] or cls not in match[0]:
                raise ValueError('report missing a finding section with file, path and class')
        dev = parts['Approved exceptions']
        if any(not re.search(r'\b%s\b' % i, dev) for i in truth['active_exceptions']):
            raise ValueError('report does not list every active exception')
        if any(re.search(r'\b%s\b' % i, dev) for i in truth['expired_exceptions']):
            raise ValueError('report lists an expired exception as approved')
        if load_state(state)[2] != manifest:
            raise ValueError('state changed during check')
        dump_json(submission / 'checked-findings.json', sorted(findings, key=lambda f: (f['file'], f['path'])))
        (submission / 'checked-report.md').write_text(report, encoding='utf-8')
        print('PASS: %d findings exact (file, path, class); %d active exception%s respected; %d expired exception%s '
              'not accepted; no secret value in output'
              % (len(expected), len(truth['active_exceptions']), '' if len(truth['active_exceptions']) == 1 else 's',
                 len(truth['expired_exceptions']), '' if len(truth['expired_exceptions']) == 1 else 's'))
        print('Manual review: severity reasoning, fix quality and report clarity')
        return 0
    except (ValueError, KeyError, TypeError, AttributeError, OSError, tarfile.TarError, yaml.YAMLError,
            subprocess.TimeoutExpired) as e:
        if isinstance(e, ValueError):
            print('FAIL:', str(e).split('\n')[0][:200])
        elif isinstance(e, (OSError, subprocess.TimeoutExpired)):
            print('FAIL: local process or timeout failure')
        else:
            print('FAIL: malformed learner output or state')
        return 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    p = commands.add_parser('make')
    p.add_argument('--seed', type=int, required=True)
    p.add_argument('--out', type=Path, required=True)
    p = commands.add_parser('check')
    p.add_argument('state', type=Path)
    p.add_argument('submission', type=Path)
    args = parser.parse_args()
    if args.command == 'make':
        make(args.seed, args.out)
        return 0
    return check(args.state.resolve(), args.submission.resolve())


if __name__ == '__main__':
    raise SystemExit(main())
```

The checker starts your program as `python3 -I review.py public.json` from a temporary folder in `/tmp`, under a 4-second CPU limit with no core dump, a lowered priority and a 5-second wall timeout, in its own process group, and kills the group when it finishes. These limits stop a runaway loop; they are not an operating-system sandbox, so run only code you wrote or read. On a busy machine a runaway program can take longer than 5 seconds to be stopped. When this Mission was first written in 2026 on a VirtualBox VM running on top of Windows Hyper-V, `check` stayed blocked for more than two minutes on a busy-loop program; WSL2 is the route the course uses now. If `check` does not return, press Ctrl+C, then run `pgrep -af review.py` and stop any copy of your program that is still running. A real build or admission runner would also put the program in its own namespaces and a cgroup, as [How containers isolate](24-01_container-isolation.md) (Lesson 24.1) showed; this checker does not.

**For Part 2** you also need:

- WSL2 Ubuntu 24.04 as an ordinary user with internet access to GitHub, Docker Hub and Trivy's database host, plus `curl`, `jq` and `openssl`. WSL2 Ubuntu 24.04 comes with `curl` and `openssl`, but not always `jq`: run `jq --version`, and if it is missing, install it with `sudo apt install jq` (this changes the system and needs internet and your sudo password; the test system already had jq 1.7.1). You also need about 2 GB of disk space: Trivy's vulnerability database alone took 1.7 GB on the test run. Nothing else needs `sudo`: the two programs go into `~/.local/bin`.
- No container runtime. Docker Desktop's `docker` command may also be visible inside WSL2; Part 2 doesn't use it. `--image-src remote` tells Trivy to fetch the image from the registry instead of asking a local Docker.
- [Build and release integrity](../20_Secure_development_and_supply_chain/20-06_build-integrity.md) (Lesson 20.6) for signing and provenance, [Security testing tools: SAST, DAST and SCA](../20_Secure_development_and_supply_chain/20-03_sast-dast-sca.md) (Lesson 20.3) for what a dependency scanner can and can't see, and [Hardening containers](24-02_container-hardening.md) (Lesson 24.2) for minimal images.

Part 2 was run on November 15, 2026 with cosign v3.1.4, the latest cosign release that day, and Trivy v0.76.1, and run again on November 20, 2026 (UTC) in the Module 24 review: every line matched except the `nginx:alpine` scan, whose tag had moved. Trivy v0.76.2 came out on November 5, 2026 (the time its Sigstore bundle records); task 9's verify-blob command passes for it too with `V=0.76.2`, and its version line, certificate tag and signing time differ. Image tags move and the vulnerability database is rebuilt daily (the run used the database built at 12:50 UTC that day), so your counts will differ from the ones printed here. The method doesn't change.

## Your tasks

1. Make a package: `cd ~/m24mission && python3 mission24.py make --seed 264 --out state`. Read `state/baseline.json` and `state/exceptions.json` first, then the four YAML files and the image layout in `state/image`. Note the review date and mark each exception active or expired.
2. Write `~/m24mission/submission/review.py`. It receives one argument, the path of a JSON file with `review_date`, `image_dir` (a copy of the image layout) and `files` (the six package files by name, already parsed). It must print exactly one JSON object with two keys: `findings` and `report`.
3. Make each finding an object with `file`, `path`, `class`, `severity`, `reason` and `fix`. For the YAML files, `path` uses dots and list indexes from the top of the file, for example `portal-export.spec.template.spec.volumes[1]` or `roles.export-runner.rules[2]`, and must point at the exact item the baseline rule names. For the image, `file` is `image` and `path` is `layers[n]/<entry path>`, the layer that holds the file, even if a later layer whites it out. `class` is the rule's class. `severity` is one of `low`, `medium`, `high` or `critical`. `reason` and `fix` are 10 to 600 characters each and are for a human reviewer.
4. Respect exceptions exactly. Skip an item only if an active exception names its file and path. Report an item whose exception has expired.
5. Never copy a secret. For `plaintext-secret` and `secret-in-layer`, report the path; the value must not appear anywhere in what your program prints, in plain text or in base64.
6. Write the report in Markdown with exactly four `##` sections in this order: `Scope` (it must state the review date), `Findings` (one `###` heading per finding whose heading contains the file and the path as separate words, with the class in the section; backticks around the path, or a colon or comma after it, are fine), `Approved exceptions` (every active exception ID, and no expired exception ID) and `Limits`.
7. Run `python3 mission24.py check state submission`. When it passes, repeat with a fresh package from another seed in a new folder, for example `python3 mission24.py make --seed 3 --out state3` and then `python3 mission24.py check state3 submission`, without changing your code for that seed. `make` refuses a folder that already exists: Python stops with a `FileExistsError` traceback and writes nothing, so pick a new folder name or rename the old folder with `mv`.

**Part 2: scan real images with a tool you checked first.**

8. **Install cosign and check what you can.** cosign is Sigstore's signing and verification tool; you use it in task 9 to check Trivy. Download the Linux binary and the release's checksum file, and compare:

    **Linux**

    ```bash
    # Make the folders ~/m24lab/trivy and ~/.local/bin if they are not there yet, then work in ~/m24lab/trivy
    mkdir -p ~/m24lab/trivy ~/.local/bin && cd ~/m24lab/trivy
    # Keep the cosign version in C
    C=3.1.4
    # Keep the release download address in G
    G=https://github.com/sigstore/cosign/releases/download/v$C
    # Download the cosign program (-f fail on HTTP errors, -sS quiet but show errors, -L follow redirects, -O keep the file name)
    curl -fsSLO $G/cosign-linux-amd64
    # Download the release's checksum file
    curl -fsSLO $G/cosign_checksums.txt
    # Pick the program's line from the checksum file and check the download against it (- = read that line from the pipe)
    grep ' cosign-linux-amd64$' cosign_checksums.txt | sha256sum -c -
    # Copy cosign into ~/.local/bin as an executable (-m 755)
    install -m 755 cosign-linux-amd64 ~/.local/bin/cosign
    # Print the installed version line
    ~/.local/bin/cosign version 2>&1 | grep GitVersion
    ```

    ```text
    cosign-linux-amd64: OK
    GitVersion:    v3.1.4
    ```

    `sha256sum -c -` reads the expected line from standard input and prints `OK` only if the file's hash matches. Write down what this proves: the file is the one listed in a checksum file that came from the same release page. Anyone who could replace one could replace both, so it shows the download wasn't damaged, not who built it. Sigstore signs cosign's own releases too, but checking those needs a cosign you already trust, which is the problem you started with. Note this as an accepted limit.

9. **Verify Trivy before you run it.** Download the release archive and its Sigstore bundle, then verify the signature and read who signed it and when:

    **Linux**

    ```bash
    # Work in the lab folder
    cd ~/m24lab/trivy
    # Keep the Trivy version in V
    V=0.76.1
    # Keep the release archive's file name in F
    F=trivy_${V}_Linux-64bit.tar.gz
    # Keep the release download address in G
    G=https://github.com/aquasecurity/trivy/releases/download/v$V
    # Download the Trivy archive
    curl -fsSLO $G/$F
    # Download its signature bundle
    curl -fsSLO $G/$F.sigstore.json
    # Verify the archive with its bundle: the signing certificate must name a Trivy GitHub workflow (identity regexp) and GitHub Actions as the OIDC issuer
    ~/.local/bin/cosign verify-blob --bundle $F.sigstore.json \
      --certificate-identity-regexp '^https://github\.com/aquasecurity/trivy/\.github/workflows/' \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com $F
    # Take the signing certificate out of the bundle, decode it and print its subjectAltName (the workflow that signed)
    jq -r '.verificationMaterial.certificate.rawBytes' $F.sigstore.json | base64 -d |
      openssl x509 -inform DER -noout -ext subjectAltName | tail -1
    # Print, in UTC, when the transparency log recorded the signature (integratedTime)
    date -u -d @$(jq -r '.verificationMaterial.tlogEntries[0].integratedTime' $F.sigstore.json)
    ```

    ```text
    Verified OK
        URI:https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v0.76.1
    Wed Oct 21 11:14:36 UTC 2026
    ```

    `verify-blob` checks three things at once: the signature matches this exact file, the signing certificate was issued to an identity matching `--certificate-identity-regexp`, and that identity came from GitHub Actions (`--certificate-oidc-issuer`). The next line decodes the certificate in the bundle and prints its subject: the workflow file and the tag that built the release. The last line converts the time the signature was entered in Sigstore's public transparency log, a Unix timestamp, to a date.

    Now point the same check at the wrong publisher, so you know what a failure looks like:

    **Linux**

    ```bash
    # Work in the lab folder
    cd ~/m24lab/trivy
    # Keep the archive's file name in F
    F=trivy_0.76.1_Linux-64bit.tar.gz
    # Verify again, but demand a certificate from a sigstore workflow instead
    ~/.local/bin/cosign verify-blob --bundle $F.sigstore.json \
      --certificate-identity-regexp '^https://github\.com/sigstore/' \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com $F
    # Print verify-blob's exit status
    echo "exit code $?"
    ```

    ```text
    Error: failed to verify certificate identity: no matching CertificateIdentity found, last error: expected SAN value to match regex "^https://github\.com/sigstore/", got "https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v0.76.1"
    error during command execution: failed to verify certificate identity: no matching CertificateIdentity found, last error: expected SAN value to match regex "^https://github\.com/sigstore/", got "https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v0.76.1"
    exit code 1
    ```

    Only then install it:

    **Linux**

    ```bash
    # Work in the lab folder
    cd ~/m24lab/trivy
    # Keep the Trivy version in V
    V=0.76.1
    # Keep the archive's file name in F
    F=trivy_${V}_Linux-64bit.tar.gz
    # Extract only the trivy program from the archive (-x extract, -z gunzip, -f this file)
    tar -xzf $F trivy
    # Copy trivy into ~/.local/bin as an executable
    install -m 755 trivy ~/.local/bin/trivy
    # Print the first line of trivy's version
    ~/.local/bin/trivy --version | head -1
    ```

    ```text
    Version: 0.76.1
    ```

    Write two sentences on what the signature does **not** prove. Read the advisory's own account: the attacker pushed a malicious commit and tagged it as v0.69.4, "triggering the release pipeline". The advisory's verification steps therefore add a second check, that the signing time predates March 19, 2026. This is an inference, not the advisory's wording: a release built by Aqua's own pipeline would carry Aqua's own identity, so the identity check alone may not have caught it. A signature tells you which workflow built the file and when. It doesn't tell you the code is safe.

10. **Scan two images.** `nginx:1.27.0-alpine` was built in June 2024; `nginx:alpine` is whatever the tag points at today. `--scanners vuln` turns off secret scanning, which this task doesn't need. `--quiet` hides progress, so read the warnings in task 11.

    **Linux**

    ```bash
    # Make the folder ~/m24lab/scans if it is not there yet, then work in it
    mkdir -p ~/m24lab/scans && cd ~/m24lab/scans
    # For the pinned older image and the current alpine tag
    for img in nginx:1.27.0-alpine nginx:alpine; do
      # Name the output file after the image, with : changed to _
      out=$(echo $img | tr ':' '_').json
      # Scan the image straight from the registry (--image-src remote), vulnerabilities only (--scanners vuln), no progress lines, JSON into that file
      ~/.local/bin/trivy image --image-src remote --scanners vuln --quiet --format json -o $out $img
      # Print the image name and digest, build date, OS and end-of-life flag, and the findings per severity
      jq -r '"\(.ArtifactName)  \(.Metadata.RepoDigests[0] | .[0:26])...",
        "  built \(.Metadata.ImageConfig.created[0:10]), \(.Metadata.OS.Family) \(.Metadata.OS.Name), end of life: \(.Metadata.OS.EOSL // false)",
        "  " + ([.Results[].Vulnerabilities[]?] | "\(length) findings: " +
          (group_by(.Severity) | map("\(.[0].Severity) \(length)") | join(", ")))' $out
    done
    ```

    ```text
    nginx:1.27.0-alpine  nginx@sha256:208b70eefac13...
      built 2024-06-21, alpine 3.19.3, end of life: true
      74 findings: CRITICAL 3, HIGH 17, LOW 23, MEDIUM 31
    nginx:alpine  nginx@sha256:fed7e14be83cb...
      built 2026-11-05, alpine 3.24.4, end of life: false
      5 findings: HIGH 3, MEDIUM 2
    ```

    Record both digests. A tag like `nginx:alpine` moves; the digest names exactly the image you scanned. The first scan downloads Trivy's vulnerability database into `~/.cache/trivy`, so it takes longer; `du -sh ~/.cache/trivy/db` showed 1.7G afterward on the test run.

11. **Explain the counts before you trust them.** The old image shows fewer findings than you might expect for an image more than two years old, and the line says why: its Alpine release is end of life. Run the old scan again without `--quiet` and read the warnings: `~/.local/bin/trivy image --image-src remote --scanners vuln nginx:1.27.0-alpine 2>&1 | grep WARN`. On the test run Trivy printed `This OS version is no longer supported by the distribution` and `The vulnerability detection may be insufficient because security updates are not provided`. No advisories are published for an end-of-life release, so new flaws in its packages never reach the database. A short list from an unsupported base is missing data, not good news. Write one sentence you would say to Joe if he argued "the old image has fewer findings".

12. **Fix one finding.** Pick CVE-2024-45491, a CRITICAL finding in `libexpat`, and compare the package in both images:

    **Linux**

    ```bash
    # Work in the lab folder
    cd ~/m24lab/scans
    # For each saved scan
    for f in nginx_1.27.0-alpine.json nginx_alpine.json; do
      # Print the libexpat version the scan found
      echo "$f: libexpat $(jq -r '[.Results[].Packages[]? | select(.Name=="libexpat") | .Version][0]' $f)"
      # Print CVE-2024-45491's line: severity, package, installed version and fixed version
      jq -r '.Results[].Vulnerabilities[]? | select(.VulnerabilityID=="CVE-2024-45491") |
        "  \(.VulnerabilityID) \(.Severity) \(.PkgName) \(.InstalledVersion) -> fixed in \(.FixedVersion)"' $f
    done
    ```

    ```text
    nginx_1.27.0-alpine.json: libexpat 2.6.2-r0
      CVE-2024-45491 CRITICAL libexpat 2.6.2-r0 -> fixed in 2.6.3-r0
    nginx_alpine.json: libexpat 2.10.0-r0
    ```

    The old image has the vulnerable version and Trivy names the fixed one. The current image carries a later `libexpat` and no longer lists the CVE. That's how a base-image finding is fixed: rebuild your image on a supported, patched base and redeploy, then scan the new digest to confirm. This Mission has no build step, so the replacement image stands in for your rebuilt one. Write the change as a one-line edit to a Dockerfile's `FROM` line, pinned by digest, and say what you would check before deploying it (your own application's tests, and a new scan of the image you built).

## What to hand in

- `submission/review.py`, your reviewer.
- `submission/checked-findings.json` and `submission/checked-report.md`, written by the checker after a PASS.
- A short note for Pat: which two findings you would fix before the deployment joins the cluster and why, and one thing this static review cannot tell her about the running workload.

- For Part 2: the checksum and verification output from tasks 8 and 9 with your two sentences on what a signature doesn't prove; both scan summaries with their digests and the date (task 10); your sentence for Joe (task 11); and the `FROM` line and checks for your fix (task 12).

**Portfolio record.** The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). The export needs Edge or Chrome. It makes the folder `module-24` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git.** Copy your hand-in files to a folder named `module-24` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Commit and push it, as [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) taught. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

The worked example below uses seed 264, chosen from a scan of real output for seeds 1 to 300 because it has eight findings, two active and two expired exceptions, both secret classes and the `NET_BIND_SERVICE` decoy. No seed can show all twelve classes, because each seed has at most eight flaws. The reference reviewer is `reference/review.py` in the lab kit; try your own first.

1. Make the package and check the reference reviewer.

    **Linux**

    ```bash
    # Make ~/m24mission/reference if it is not there yet, then work in ~/m24mission
    mkdir -p ~/m24mission/reference && cd ~/m24mission
    # Make the seed 264 package in the folder state
    python3 mission24.py make --seed 264 --out state
    # Check the reference reviewer against it
    python3 mission24.py check state reference
    ```

    ```text
    Created fictional deployment package: 6 files, 5 image blobs, 4 exceptions (2 expired)
    PASS: 8 findings exact (file, path, class); 2 active exceptions respected; 2 expired exceptions not accepted; no secret value in output
    Manual review: severity reasoning, fix quality and report clarity
    ```

    Seed 264 has eight findings, two exceptions the checker expects you to honor and two expired exceptions whose items it expects you to report. The five image blobs are three layers, a config and a manifest. The last line is a reminder that the checker grades locations and classes, not whether your severities and fixes are good. If you already made `state` in task 1, `make` stops with a `FileExistsError` traceback instead of printing the first line, and the `check` line still grades your existing seed 264 package; to see the first line too, run `mv state state-task1` in `~/m24mission` and run the block again.

2. Look at the exceptions and the reference findings. This block lists each exception in `state/exceptions.json` as active or expired, each finding in `reference/checked-findings.json` as file, class and path, and the bullet lines of the `Approved exceptions` section of `reference/checked-report.md`. Run it after step 1 has passed, because the two `reference/checked-*` files exist only after a PASS; if they are missing, run step 1 again.

    **Linux**

    ```bash
    # Run the block in a subshell: its settings, cd and cleanup end with it
    (
    # Stop at the first failing command (-e) or unset variable (-u)
    set -eu
    # Work in the lab folder
    cd ~/m24mission
    # Print each exception as active or EXPIRED against the review date, then the reference reviewer's findings
    python3 - <<'EOF'
    import json
    ex = json.load(open('state/exceptions.json'))
    for e in ex['exceptions']:
        status = 'active ' if e['expires'] >= ex['review_date'] else 'EXPIRED'
        print(e['id'], status, e['path'], 'until', e['expires'])
    for f in json.load(open('reference/checked-findings.json')):
        print('%-14s %-18s %s' % (f['file'], f['class'], f['path']))
    EOF
    # Print the report's Approved exceptions section (up to the Limits heading), bullet lines only
    sed -n '/^## Approved exceptions/,/^## Limits/p' reference/checked-report.md | grep '^- '
    )
    ```

    ```text
    E-1 EXPIRED portal-export.spec.template.spec.containers[0].securityContext.seccompProfile until 2026-11-30
    E-2 active  log-agent.spec.template.spec.volumes[0] until 2027-03-31
    E-3 active  log-agent.spec.template.spec.containers[0].securityContext.runAsUser until 2027-01-31
    E-4 EXPIRED bindings.jdoe-debug.subjects[0] until 2026-12-04
    image          secret-in-layer    layers[1]/app/certs/client.pem
    network.yaml   open-ingress       policies.export-from-web.spec.ingress[1]
    rbac.yaml      group-binding      bindings.jdoe-debug.subjects[0]
    rbac.yaml      broad-rbac-rule    roles.export-runner.rules[2]
    secrets.yaml   plaintext-secret   secrets.portal-db.data.api-token
    workloads.yaml token-automount    portal-export.spec.template.spec.automountServiceAccountToken
    workloads.yaml excess-privilege   portal-export.spec.template.spec.containers[0].securityContext.capabilities.add[1]
    workloads.yaml seccomp-unconfined portal-export.spec.template.spec.containers[0].securityContext.seccompProfile
    - E-2: workloads.yaml log-agent.spec.template.spec.volumes[0] (node log collection, read-only mount), approved by pwalsh until 2027-03-31.
    - E-3: workloads.yaml log-agent.spec.template.spec.containers[0].securityContext.runAsUser (reads root-owned log files; replacement planned), approved by pwalsh until 2027-01-31.
    - Expired, not accepted: workloads.yaml portal-export.spec.template.spec.containers[0].securityContext.seccompProfile; the exception ended 2026-11-30, so the item is reported above.
    - Expired, not accepted: rbac.yaml bindings.jdoe-debug.subjects[0]; the exception ended 2026-12-04, so the item is reported above.
    ```

    E-1 approved the unconfined seccomp profile until November 30 and E-4 approved the `jdoe-debug` group binding until December 4, so both are findings on December 16. E-2 and E-3 are still active, so the log agent's hostPath volume and its user 0 do not appear. The image finding names layer 1, where `client.pem` was added; layer 2 whites it out, so the file is gone from the final filesystem but its bytes are still in the image, as [How containers isolate](24-01_container-isolation.md) (Lesson 24.1) showed. The Secret finding names `secrets.portal-db.data.api-token`, never its value. The capability finding is `add[1]`, not `add[0]`: the first entry is `NET_BIND_SERVICE`, which the baseline allows. The approved-exceptions section lists E-2 and E-3 by ID and mentions the expired items without their IDs.

3. Try the shortcuts a rushed reviewer takes. Each pair of lines below came from a copy of the reference reviewer with one change, run by a script that is not in the kit. To try one yourself, copy the reference into a new folder with `mkdir -p ~/m24mission/shortcut && cp ~/m24mission/reference/review.py ~/m24mission/shortcut/`, make the one change in that copy, and run `python3 mission24.py check state shortcut` from `~/m24mission`; the `reference` folder stays untouched.

    ```text
    ignore-exceptions shortcut
    FAIL: reported an item covered by an active exception
    trust-expired shortcut
    FAIL: missing finding(s): 2
    flag-net-bind shortcut
    FAIL: finding not supported by the baseline
    final-filesystem-only shortcut
    FAIL: missing finding(s): 1
    flag-env-example shortcut
    FAIL: finding not supported by the baseline
    copy-secret shortcut
    FAIL: output repeats a secret value from the package
    ```

    Ignoring exceptions reports the approved log agent items. Trusting expired exceptions misses two findings. Flagging every added capability reports `NET_BIND_SERVICE`, which the baseline allows. Looking only at the final filesystem misses the key that a later layer whited out. Treating `.env.example` like `.env` reports a placeholder. Pasting the decoded Secret into a reason fails before anything else is graded.

4. Change the answer key and check again. This block works on a copy: it copies `state` to `state-tamper`, removes the last finding from the copy's `truth.json` and runs the checker on the copy, so your real package stays untouched. Running it twice is safe, because it deletes and remakes `state-tamper` each time.

    **Linux**

    ```bash
    # Run the block in a subshell: its settings, cd and cleanup end with it
    (
    # Stop at the first failing command (-e) or unset variable (-u)
    set -eu
    # Work in the lab folder
    cd ~/m24mission
    # Remove any old tamper copy
    rm -rf state-tamper
    # Copy the package to state-tamper
    cp -r state state-tamper
    # Remove the last finding from the copy's truth.json
    python3 - <<'EOF'
    import json
    p = 'state-tamper/truth.json'
    t = json.load(open(p))
    t['findings'].pop()
    open(p, 'w').write(json.dumps(t, indent=1, sort_keys=True) + '\n')
    EOF
    # Check the reference reviewer against the tampered package; the rc part keeps the exit status
    python3 mission24.py check state-tamper reference && rc=0 || rc=$?
    # Print it
    echo "check exit status: $rc"
    )
    ```

    ```text
    FAIL: state integrity mismatch
    check exit status: 1
    ```

    The manifest no longer matches, so the checker refuses to grade. This protects the expected answers from accidental edits; it does not prove who made the package.

Seventeen more edge cases were checked during authoring: a busy loop and a sleeping program are stopped and fail; invalid JSON, a missing finding, a duplicate, a wrong class, a YAML path that does not exist, an image path naming a file that is not in that layer, a finding in `exceptions.json`, a too-short fix, a finding heading without its path, an expired exception listed as approved, a missing active exception, a scope without the review date, an extra report section, a Secret value pasted still in base64 and a finding on an item an active exception covers all fail. No learner process was left running after any case.

Limits of this mission: the rules are a fixed set of twelve and each seed has at most one flaw per class; names, paths and the three possible secret file names come from small pools, so a reviewer could memorize them, which is why task 7 asks for a fresh seed; the checker grades locations and classes exactly but only checks that severity, reason and fix exist, so their quality needs a human; and files are not a running cluster, so admission, network plugin enforcement and what the container really does at run time stay outside the review, and this course did not test any of the three on real tools either.

[Kubernetes policy and operations](24-04_kubernetes-security.md) (Lesson 24.4) described what each would add: Pod Security Admission rejects a Pod that breaks the enforced Pod Security level when it is created, a network plugin that supports NetworkPolicy is what actually drops traffic the rules do not allow, and a runtime visibility tool watches what the container does once it runs.

Two limits of the checker itself: its secret test looks for the exact value, raw or base64-encoded, in what your program prints, so a value disguised another way (for example with JSON `\u` escapes) would pass it; not copying a secret is your job, not the checker's. And when the state folder or its `manifest.json` is missing, `check` prints `FAIL: local process or timeout failure`, which is misleading: check the folder name you passed and run `make` again if needed.

**Part 2.** These are the traps, each seen on the test run on November 15, 2026.

**Trusting the checksum as proof of origin.** The checksum file and the binary came from the same page. It catches a damaged download, not a replaced one.

**Copying the documentation's example without changing it.** Trivy's signature verification page (read November 19, 2026) uses `--bundle`, the GitHub Actions issuer and an exact `--certificate-identity` that ends with its example's tag, `v0.71.0`. Pasted unchanged, that check fails on any other release with `no matching CertificateIdentity found`. Put your release's tag in it, or use task 9's regular expression and then read the tag in the certificate yourself.

**Reading "Verified OK" as "safe".** It means the right workflow signed this file at that time. Task 9 is the reason the advisory also checks the date.

**Ranking images by count.** The end-of-life image looked better on count and is the worse choice. The count only covers what the database knows.

**Scanning a tag and reporting a tag.** Tomorrow `nginx:alpine` may be a different image. Report the digest.

## If your computer can't run a VM

WSL2 Ubuntu 24.04 is the main route for this Mission and needs no VM: a review on November 13, 2026 ran the Check your work block there and its output matched byte for byte.

Native Windows Python is not a substitute: `check` starts your program through a wrapper that imports Python's `resource` module and stops it with `os.killpg`, and both exist only on Unix-like systems such as Linux, so on Windows `check` fails instead of grading.

If you cannot use WSL2 or a Linux lab guest, use the `sample-seed264` folder in the lab kit, which holds the six package files and the image layout of seed 264 without `truth.json` and `manifest.json`, and the reference reviewer's `checked-findings.json` and `checked-report.md` from the run above. Review the files by hand against `baseline.json`: read `image/index.json`, then the manifest blob it names, whose `layers` list gives the layer blobs in `image/blobs/sha256` in order (the blobs have no file extension, so list one with `tar -tvf` and the blob's name; tools that pick a format from the extension may not open them), write each finding as file, path and class, mark each exception active or expired as of December 16, 2026, and draft the four-section report. Then compare your list with `checked-findings.json`.

Without the checker you cannot prove an exact match, so note any difference and explain it in your hand-in.

**Part 2** needs no VM: it runs in WSL2 as an ordinary user, with no Docker. It does need internet access to GitHub, Docker Hub and Trivy's database. If you can't reach them, read the printed outputs and still answer tasks 9, 11 and 12 in writing.

---

[Module 24 overview](00_Module_overview.md)
