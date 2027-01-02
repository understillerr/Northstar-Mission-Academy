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
for ns in [d['metadata']['name'] for d in docs if d['kind'] == 'Namespace' and d['metadata']['name'] in policies]:
    for p in policies[ns]:
        found += [(name_of(p), path, rule) for path, rule in policy_findings(p['spec'], pods.get(ns, []))]
print(json.dumps({'findings': [{'object': o, 'path': p, 'rule': r} for o, p, r in sorted(found)]}, indent=1))
