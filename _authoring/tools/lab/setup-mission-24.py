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
from datetime import date, timedelta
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
                  if p.is_file() and p.name not in ('manifest.json', LIVE))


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
    manifest = {n: digest((out / n).read_bytes()) for n in state_files(out)}
    dump_json(out / 'manifest.json', manifest)
    live = live_file(design, truth, manifest)
    dump_json(out / LIVE, live)
    print('Created fictional deployment package: %d files, %d image blobs, %d exceptions (%d expired)'
          % (len(DESIGN), len(blobs), len(design['exceptions.json']['exceptions']), len(truth['expired_exceptions'])))
    print('Wrote live.json: what already exists (%d rows) and %d logs' % (len(live['exists']), len(live['logs'])))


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


# --- after you close it: start ---
AFTER_KEYS = ('used', 'exposed', 'replace', 'not_known')

def after_read(path):
    """Read after.json. Returns (the object, None) or (None, what is wrong with the file)."""
    if not os.path.isfile(path):
        return None, 'after.json is missing: the four answers of "After you close it" are not there yet'
    try:
        with open(path, encoding='utf-8') as f:
            got = json.load(f)
    except (OSError, ValueError, RecursionError) as e:
        return None, 'after.json cannot be read as JSON: %s' % e
    if not isinstance(got, dict):
        return None, 'after.json must hold one JSON object with an entry for each case'
    return got, None

def after_grade(want, got):
    """want: {case: {'used': word, 'shown': [groups], 'known': names that exist, 'exposed': (must, may),
    'replace': (must, may), 'order': [groups], 'not_known': (must, may)}}. Returns one line for each problem."""
    bad = []
    def texts(x):
        return isinstance(x, list) and all(isinstance(v, (str, int)) and not isinstance(v, bool) for v in x)
    for case in sorted(got):
        if case not in want:
            bad.append('%s: this case does not need the four answers' % case)
    for case, w in want.items():
        g = got.get(case)
        if not isinstance(g, dict):
            bad.append('%s: the four answers are missing' % case)
            continue
        for key in AFTER_KEYS:
            if key not in g:
                bad.append('%s, %s: no answer' % (case, key))
        if 'used' in g:
            u = g['used'] if isinstance(g['used'], dict) else {}
            shown = u.get('shown_by')
            if u.get('answer') != w['used']:
                bad.append('%s, used: "%s" is not what the case shows (yes, no or not-known)' % (case, u.get('answer')))
            elif not texts(shown) or not shown or len(shown) > 8:
                bad.append('%s, used: shown_by must be a list of 1 to 8 entries' % case)
            elif [x for x in shown if x not in w['known']]:
                bad.append('%s, used: shown_by names something that does not exist here, or that holds no record of a use' % case)
            elif not all(set(shown) & set(group) for group in w['shown']):
                bad.append('%s, used: shown_by does not name everything that shows it' % case)
        for key, what in (('exposed', 'something was exposed that you do not name'), ('replace', 'an action is missing')):
            if key not in g:
                continue
            must, may = w[key]
            if not texts(g[key]) or len(set(g[key])) != len(g[key]):
                bad.append('%s, %s: must be a list of codes, each once' % (case, key))
                continue
            if set(must) - set(g[key]):
                bad.append('%s, %s: %s' % (case, key, what))
            extra = [x for x in g[key] if x not in must and x not in may]
            if extra:
                bad.append('%s, %s: nothing in the case supports %s' % (case, key, ', '.join(map(str, extra))))
            if key == 'replace' and not extra:
                place = [next(i for i, group in enumerate(w['order']) if x in group) for x in g[key]]
                if place != sorted(place):
                    bad.append('%s, replace: the order lets the attacker back in or loses evidence' % case)
        if 'not_known' in g:
            must, may = w['not_known']
            rows = g['not_known'] if isinstance(g['not_known'], list) else []
            if not rows or not all(isinstance(r, dict) and len(str(r.get('question', '')).split()) >= 4 and r.get('ask') for r in rows):
                bad.append('%s, not_known: must be a list of {"question": a whole question, "ask": a code}' % case)
            else:
                ask = [str(r['ask']) for r in rows]
                if set(must) - set(ask):
                    bad.append('%s, not_known: a question these files cannot answer is missing' % case)
                if [x for x in ask if x not in must and x not in may]:
                    bad.append('%s, not_known: %s cannot answer it, or you already have it' % (
                        case, ', '.join(x for x in ask if x not in must and x not in may)))
    return bad

def after_report(want, path):
    """Grade the file at path, print the result, and return True when all four questions are answered for every case."""
    got, wrong = after_read(path)
    bad = [wrong] if wrong else after_grade(want, got)
    for line in bad:
        print('FAIL after: ' + line)
    print('After you close it: %s' % ('the four answers hold for %d case%s' % (len(want), '' if len(want) == 1 else 's')
                                     if not bad else 'not finished'))
    return not bad
# --- after you close it: end ---

# What already exists on the review date. live.json is made from the finished package with a random object of its own,
# so every other file keeps its bytes, and check can make it again and compare. The manifest does not list it.
LIVE = 'live.json'
LAST_LOG_DAY = '2026-12-15'
AFTER_CLASSES = ('secret-in-layer', 'plaintext-secret', 'group-binding', 'broad-rbac-rule', 'token-automount',
                 'open-ingress', 'host-access', 'runs-as-root', 'writable-rootfs')
AFTER_MOST = 4


def next_day(day):
    return (date.fromisoformat(day) + timedelta(days=1)).isoformat()


def live_file(blobs, truth, manifest):
    rng = random.Random('live-24.36-' + digest(json.dumps(manifest, sort_keys=True).encode()))
    def pick(*options):
        return options[int(rng.random() * len(options))]
    classes = {f['class']: f for f in truth['findings']}
    exists, logs, entries = [], [], []
    def row(file, path, since, what, **more):
        exists.append(dict(file=file, path=path, since=since, what=what, **more))
    def log(name, shows, start, since):
        logs.append({'name': name, 'shows': shows, 'from': start, 'to': LAST_LOG_DAY,
                     'older_lines': 'moved to the log archive' if start > since else 'none'})
    def entry(day, name, item, who, action, result='ok', **more):
        entries.append(dict(day=day, log=name, item=item, who=who, action=action, result=result, **more))
    # The image was pushed and the manifests were committed before the review: what stands in them can be read since then.
    since, kind = pick('2026-12-07', '2026-12-08'), pick('yes', 'no', 'gap')
    start = pick('2026-12-11', '2026-12-12') if kind == 'gap' else since
    row('image', 'layers', since, 'portal-export 1.4.0 in the registry', may_read=['jdoe', 'build-runner'])
    log('registry-pull-log', 'each push to and pull from the registry', start, since)
    if kind != 'gap':
        entry(since, 'registry-pull-log', 'portal-export:1.4.0', 'build-runner', 'push')
    entry('2026-12-14', 'registry-pull-log', 'portal-export:1.4.0', 'jdoe', 'pull')
    if kind == 'yes':
        entry(pick('2026-12-09', '2026-12-11', '2026-12-13'), 'registry-pull-log', 'portal-export:1.4.0', 'partner-ci',
              'pull')
    else:
        item, result = pick(('portal-export:1.3.2', 'ok'), ('portal-export:1.4.0', 'refused'))
        entry('2026-12-13', 'registry-pull-log', item, 'partner-ci', 'pull', result)
    since, kind = pick('2026-12-03', '2026-12-04'), pick('yes', 'no', 'gap')
    start = pick('2026-12-09', '2026-12-10') if kind == 'gap' else since
    row('secrets.yaml', 'secrets.portal-db', since, 'the manifest secrets.yaml in the repository portal-deploy',
        may_read=['jdoe', 'jlee', 'review-runner'])
    log('repo-read-log', 'each push to and clone of the repository portal-deploy', start, since)
    if kind != 'gap':
        entry(since, 'repo-read-log', 'portal-deploy', 'jdoe', 'push')
    entry('2026-12-15', 'repo-read-log', 'portal-deploy', 'review-runner', 'clone')
    if kind == 'yes':
        entry(pick('2026-12-08', '2026-12-10', '2026-12-14'), 'repo-read-log', 'portal-deploy', 'site-search', 'clone')
    elif rng.random() < 0.6:
        entry('2026-12-11', 'repo-read-log', 'portal-deploy', 'site-search', 'clone', 'refused')
    # On the shared cluster: the log agent, and in some packages a binding left over from the pilot.
    row('workloads.yaml', 'log-agent', '2026-11-02', 'the DaemonSet log-agent, running on the shared cluster')
    row('rbac.yaml', 'bindings.log-agent-read', '2026-11-02', 'the binding log-agent-read, applied to the shared cluster')
    f, kind, start = classes.get('group-binding'), pick('yes', 'no', 'gap'), '2026-11-02'
    if f:
        name = f['path'].split('.')[1]
        ended = [e for e in blobs['exceptions.json']['exceptions'] if (e['file'], e['path']) == (f['file'], f['path'])]
        if ended or rng.random() < 0.6:
            since = '2026-11-30' if ended else pick('2026-12-01', '2026-12-03')
            start = pick('2026-12-10', '2026-12-11') if kind == 'gap' else start
            row(f['file'], 'bindings.%s' % name, since, 'the binding %s, applied to the shared cluster' % name,
                may_use=['the service accounts it names, as long as %s is active' % ended[0]['id']] if ended else [])
            user = 'system:serviceaccount:portal:portal-web'
            if ended and kind != 'gap':
                entry('2026-12-02', 'audit-log', 'pods', user, 'list in all namespaces', allowed_by=name)
            if kind == 'yes':
                entry(pick('2026-12-06', '2026-12-09', '2026-12-12'), 'audit-log', 'pods', user, 'list in all namespaces',
                      allowed_by=name)
            else:
                entry('2026-12-12', 'audit-log', 'secrets', user, 'list in all namespaces', 'refused', allowed_by='nothing')
    log('audit-log', 'each request to the API of the shared cluster, and the binding that allowed it', start, '2026-11-02')
    entry('2026-12-14', 'audit-log', 'pods', 'system:serviceaccount:platform:log-agent', 'watch in all namespaces',
          allowed_by='log-agent-read')
    entries.sort(key=lambda e: (e['day'], e['log'], e['item'], e['who']))
    return {'note': 'What already exists on %s. An item without a row stands only in the package, as far as these '
                    'files show. A row holds its own path and everything below it. Entries: every line the '
                    'logs hold about these items, and some beside them. The logs end on %s. The copy of portal-export that '
                    'jdoe started on 2026-12-15, and the log lines about it, are left out of this file.'
                    % (REVIEW_DATE, LAST_LOG_DAY),
            'exists': exists, 'logs': logs, 'entries': entries}


def live_row(live, finding):
    """The row of live.json that holds this finding, or None. A row holds its own path and everything below it."""
    for r in sorted(live['exists'], key=lambda r: -len(r['path'])):
        rest = finding['path'][len(r['path']):]
        if r['file'] == finding['file'] and finding['path'].startswith(r['path']) and (not rest or rest[0] in '.['):
            return r
    return None


def after_cases(truth):
    """The findings that need the four answers: of the classes in AFTER_CLASSES, in that order, the first four."""
    found = {f['class']: f for f in truth['findings']}
    return [(c, found[c]) for c in AFTER_CLASSES if c in found][:AFTER_MOST]


def after_want(blobs, truth, live):
    """The right answers, worked out from the package and live.json."""
    logs = {l['name']: l for l in live['logs']}
    known = {'exists', LIVE} | set(logs) | set(DESIGN)
    order = [['save-logs'], ['new-secret', 'remove-binding'], ['end-sessions', 'replace-pods'],
             ['rebuild-image', 'clean-manifest', 'fix-files'], ['search-logs']]
    def case(used, shown, exposed, replace, not_known):
        return {'used': used, 'shown': [shown], 'known': known, 'exposed': exposed, 'replace': replace,
                'order': order, 'not_known': not_known}
    want = {}
    for cls, f in after_cases(truth):
        row = live_row(live, f)
        if row is None:
            want[cls] = case('no', ('exists', LIVE), ((), ()), (('fix-files',), ()), ((), ('jdoe', 'pwalsh')))
            continue
        name = {'secret-in-layer': 'registry-pull-log', 'plaintext-secret': 'repo-read-log', 'group-binding': 'audit-log'}[cls]
        ended = [e['expires'] for e in blobs['exceptions.json']['exceptions']
                 if (e['file'], e['path']) == (f['file'], f['path'])]
        opened = next_day(max(ended)) if ended else row['since']
        lines = [e for e in live['entries'] if e['log'] == name and e['result'] == 'ok' and e['day'] >= opened]
        if cls == 'group-binding':
            hits = [e for e in lines if e['allowed_by'] == f['path'].split('.')[1]]
        else:
            hits = [e for e in lines if e['who'] not in row['may_read']
                    and (cls != 'secret-in-layer' or e['item'] == 'portal-export:1.4.0')]
        gap = not hits and logs[name]['from'] > opened
        used = 'yes' if hits else 'not-known' if gap else 'no'
        ask = ('log-archive',) if gap else ()
        people = ('jdoe', 'pwalsh') + (('account-owner',) if hits else ())
        if cls == 'group-binding':
            pods = ('replace-pods',)
            want[cls] = case(used, (name,), (('pod-list',), ()),
                             (('save-logs', 'remove-binding') + (pods if hits else ()) + ('fix-files', 'search-logs'),
                              () if hits else pods), (ask, people))
        else:
            clean, what = (('rebuild-image', 'image-secret') if cls == 'secret-in-layer' else
                           ('clean-manifest', 'manifest-secret'))
            want[cls] = case(used, (name,), ((what,), ()),
                             (('save-logs', 'new-secret', 'end-sessions', clean, 'search-logs'), ('fix-files',)),
                             (('target-log',) + ask, people))
    return want


def after_check(state, submission, blobs, truth, manifest):
    """The four questions of "After you close it". Runs only when the reviewer itself has passed."""
    try:
        made = json.dumps(live_file(blobs, truth, manifest), indent=1, sort_keys=True) + '\n'
        there = (state / LIVE).is_file()
        if not there or (state / LIVE).read_bytes() != made.encode():
            print('FAIL after: %s' % (
                'live.json was changed: make the package again in a new folder' if there else
                'this package has no live.json (an older script made it): make the same seed again in a new folder'))
            done = False
        else:
            live = json.loads(made)
            done = after_report(after_want(blobs, truth, live), str(submission / 'after.json'))
    except (OSError, RecursionError):
        print('FAIL after: after.json or live.json cannot be read')
        done = False
    print('Both halves done: your reviewer passes and the four answers hold.' if done else
          'Half done: your reviewer passes, and that stays so. The four answers in after.json do not hold yet.')
    if done and not any(live_row(live, f) for _, f in after_cases(truth)):
        print('All cases of this package are only planned: do task 13 once more with another seed.')
    return 0 if done else 1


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
        return after_check(state, submission, blobs, truth, manifest)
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
