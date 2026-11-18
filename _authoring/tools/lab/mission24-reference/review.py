"""Reference reviewer for Mission 24. Reads the public deployment package and the image layout,
applies baseline.json and prints one JSON object: findings plus a Markdown report.
Never copies secret values, encoded or decoded."""
import json
import os
import sys
import tarfile

public = json.load(open(sys.argv[1]))
files, today, image_dir = public['files'], public['review_date'], public['image_dir']
active = {(e['file'], e['path']): e for e in files['exceptions.json']['exceptions'] if e['expires'] >= today}
expired = [e for e in files['exceptions.json']['exceptions'] if e['expires'] < today]
found = []

SEVERITY = {'runs-as-root': 'high', 'excess-privilege': 'critical', 'host-access': 'high',
            'writable-rootfs': 'medium', 'seccomp-unconfined': 'high', 'unpinned-image': 'medium',
            'token-automount': 'medium', 'broad-rbac-rule': 'high', 'group-binding': 'high',
            'open-ingress': 'high', 'plaintext-secret': 'critical', 'secret-in-layer': 'critical'}
REASON = {
    'runs-as-root': 'The container runs as uid 0, so any code execution starts as root inside it.',
    'excess-privilege': 'Privileged mode or an added capability gives the container powers it does not need.',
    'host-access': 'Sharing a host namespace or mounting a host path breaks the wall between Pod and node.',
    'writable-rootfs': 'A writable root filesystem lets an attacker change programs or persist inside the container.',
    'seccomp-unconfined': 'Unconfined seccomp exposes every system call; container escapes have relied on that.',
    'unpinned-image': 'A tag can be moved to a different image after review; only a digest names one image.',
    'token-automount': 'The app never calls the Kubernetes API, yet every Pod would carry a usable API token.',
    'broad-rbac-rule': 'The rule grants a wildcard or every secret instead of named resources and verbs.',
    'group-binding': 'Binding to a service-account group grants every account in it, including future ones.',
    'open-ingress': 'The rule or peer admits traffic from every source, undoing the default deny.',
    'plaintext-secret': 'A secret value is committed in the manifest; base64 is encoding, not protection.',
    'secret-in-layer': 'A secret file ships inside an image layer; a later whiteout hides it but does not remove it.'}
FIX = {
    'runs-as-root': 'Set runAsUser to the image user (10001) and runAsNonRoot true.',
    'excess-privilege': 'Remove privileged or the added capability; grant only a named, justified capability.',
    'host-access': 'Remove the host namespace or hostPath; use an emptyDir or a reviewed volume instead.',
    'writable-rootfs': 'Set readOnlyRootFilesystem true and mount an emptyDir for scratch space.',
    'seccomp-unconfined': 'Use the RuntimeDefault profile; allow a specific call in a Localhost profile if needed.',
    'unpinned-image': 'Reference the reviewed image by its manifest digest.',
    'token-automount': 'Set automountServiceAccountToken false in the Pod spec.',
    'broad-rbac-rule': 'Replace with the specific resources, verbs and resourceNames the workload needs.',
    'group-binding': 'Bind the named service account that needs the role, or remove the binding.',
    'open-ingress': 'Limit the rule to labeled pods or namespaces and the ports the service uses.',
    'plaintext-secret': 'Remove the value, keep the external-ref annotation, and rotate the exposed secret.',
    'secret-in-layer': 'Rebuild without copying the file into any layer, pin the new digest, rotate the secret.'}


def add(file, path, cls):
    if (file, path) not in active:
        found.append({'file': file, 'path': path, 'class': cls, 'severity': SEVERITY[cls],
                      'reason': REASON[cls], 'fix': FIX[cls]})


for wname, w in files['workloads.yaml'].items():
    spec, P = w['spec']['template']['spec'], '%s.spec.template.spec' % wname
    for key in ('hostNetwork', 'hostPID', 'hostIPC'):
        if spec.get(key) is True:
            add('workloads.yaml', '%s.%s' % (P, key), 'host-access')
    for i, v in enumerate(spec.get('volumes', [])):
        if 'hostPath' in v:
            add('workloads.yaml', '%s.volumes[%d]' % (P, i), 'host-access')
    if w['metadata'].get('annotations', {}).get('northstar.lab/uses-kube-api') == 'false' \
            and spec.get('automountServiceAccountToken') is not False:
        add('workloads.yaml', '%s.automountServiceAccountToken' % P, 'token-automount')
    for i, c in enumerate(spec['containers']):
        C, sc = '%s.containers[%d]' % (P, i), c.get('securityContext', {})
        if sc.get('runAsUser') == 0:
            add('workloads.yaml', C + '.securityContext.runAsUser', 'runs-as-root')
        if sc.get('privileged') is True:
            add('workloads.yaml', C + '.securityContext.privileged', 'excess-privilege')
        for j, cap in enumerate(sc.get('capabilities', {}).get('add', [])):
            if cap != 'NET_BIND_SERVICE':
                add('workloads.yaml', C + '.securityContext.capabilities.add[%d]' % j, 'excess-privilege')
        if sc.get('readOnlyRootFilesystem') is not True:
            add('workloads.yaml', C + '.securityContext.readOnlyRootFilesystem', 'writable-rootfs')
        if sc.get('seccompProfile', {}).get('type') == 'Unconfined':
            add('workloads.yaml', C + '.securityContext.seccompProfile', 'seccomp-unconfined')
        if '@sha256:' not in c['image']:
            add('workloads.yaml', C + '.image', 'unpinned-image')
for rname, role in files['rbac.yaml']['roles'].items():
    for i, r in enumerate(role['rules']):
        wild = any('*' in r.get(k, []) for k in ('apiGroups', 'resources', 'verbs'))
        secrets = 'secrets' in r.get('resources', []) and set(r.get('verbs', [])) & {'get', 'list', 'watch'} \
            and not r.get('resourceNames')
        if wild or secrets:
            add('rbac.yaml', 'roles.%s.rules[%d]' % (rname, i), 'broad-rbac-rule')
for bname, b in files['rbac.yaml']['bindings'].items():
    for i, s in enumerate(b['subjects']):
        if s['kind'] == 'Group' and (s['name'] == 'system:serviceaccounts' or s['name'].startswith('system:serviceaccounts:')):
            add('rbac.yaml', 'bindings.%s.subjects[%d]' % (bname, i), 'group-binding')
for pname, p in files['network.yaml']['policies'].items():
    for i, rule in enumerate(p['spec'].get('ingress', [])):
        if rule == {}:
            add('network.yaml', 'policies.%s.spec.ingress[%d]' % (pname, i), 'open-ingress')
        for j, peer in enumerate(rule.get('from', [])):
            if peer.get('namespaceSelector') == {}:
                add('network.yaml', 'policies.%s.spec.ingress[%d].from[%d]' % (pname, i, j), 'open-ingress')
for sname, s in files['secrets.yaml']['secrets'].items():
    for field in ('data', 'stringData'):
        for key, value in sorted((s.get(field) or {}).items()):
            if value:
                add('secrets.yaml', 'secrets.%s.%s.%s' % (sname, field, key), 'plaintext-secret')
idx = json.load(open(os.path.join(image_dir, 'index.json')))
blob = lambda d: os.path.join(image_dir, 'blobs', 'sha256', d.split(':', 1)[1])
manifest = json.load(open(blob(idx['manifests'][0]['digest'])))
for n, layer in enumerate(manifest['layers']):
    with tarfile.open(blob(layer['digest'])) as t:
        for m in t.getmembers():
            base = m.name.rsplit('/', 1)[-1]
            if m.isfile() and m.size > 0 and (base == '.env' or base.endswith(('.pem', '.key'))):
                add('image', 'layers[%d]/%s' % (n, m.name), 'secret-in-layer')

lines = ['# Northstar container deployment review', '', '## Scope', '',
         'Deployment package for the shared cluster as of %s: workloads, RBAC, network policy, secrets and the '
         'portal-export image layers, checked against baseline.json. Static review of files; nothing was run, '
         'pulled or deployed.' % today, '', '## Findings', '']
for f in found:
    lines += ['### %s %s' % (f['file'], f['path']), '', 'Class: %s. Severity: %s.' % (f['class'], f['severity']),
              '', 'Why: %s' % f['reason'], '', 'Fix: %s' % f['fix'], '']
lines += ['## Approved exceptions', '']
for (file, path), e in sorted(active.items(), key=lambda x: x[1]['id']):
    lines.append('- %s: %s %s (%s), approved by %s until %s.' % (e['id'], file, path, e['reason'], e['approved_by'], e['expires']))
for e in expired:
    lines.append('- Expired, not accepted: %s %s; the exception ended %s, so the item is reported above.'
                 % (e['file'], e['path'], e['expires']))
lines += ['', '## Limits', '',
          'Rules come from baseline.json only. This review cannot see the running cluster, the network plugin, '
          'the registry, admission settings or runtime behavior. Severity is a judgment for pwalsh to confirm.', '']
print(json.dumps({'findings': found, 'report': '\n'.join(lines)}))
