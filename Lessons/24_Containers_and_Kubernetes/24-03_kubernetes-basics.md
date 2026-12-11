# Lesson 24.3: Kubernetes objects and access

Module 24: Containers and Kubernetes · about 95 minutes · status: published · facts checked 2026-11-07

## Why this matters

On May 17, 2022, the Shadowserver Foundation reported what it found when it began scanning the internet for Kubernetes API servers. It sent an HTTP GET for the `/version` path to every IPv4 address on ports 6443 and 443. On May 16, 381,645 unique addresses answered with "200 OK" and version details, out of 454,729 Kubernetes API instances it could see: nearly 84 percent. Shadowserver did no intrusive checks, so "accessible" does not mean each one was fully open. It did say this level of access was likely not intended, and it recommended putting authorization in front of the API or blocking it at the firewall.

The Kubernetes API server is the front door to a whole cluster. Every deployment, secret and permission change is a request to it. Whether a request succeeds depends on two questions the API server asks every time: who are you, and are you allowed to do this? Most of the damage in real cluster incidents comes from the answers being wrong: a server that answers too many strangers, or a permission granted far more widely than anyone meant.

Northstar's shared cluster is about to get a new tenant. jdoe has written the manifests for portal-export and, while debugging last week, gave the `portal` namespace some extra access. This lesson reads those objects and those permissions the way the API server would.

## Before you start

- Complete [How containers isolate](24-01_container-isolation.md) (Lesson 24.1) and [Hardening containers](24-02_container-hardening.md) (Lesson 24.2). A Pod is built from the containers, images and settings you met there.
- Recall roles and RBAC from [Authorization models](../10_Identity_and_access/10-04_authorization.md) (Lesson 10.4), service accounts from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3) and bearer tokens from [Talking to APIs](../08_Scripting_automation_and_version_control/08-04_apis.md) (Lesson 8.4).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM as the lab guest) as an ordinary user, with Python 3, PyYAML (Ubuntu's `python3-yaml` package) and curl. No cluster and no `kubectl` are used, and nothing here needs user namespaces, so an Ubuntu VM that restricts them works as well as WSL2. The test system is WSL2 Ubuntu 24.04.5 LTS: every output in this lesson was confirmed there on November 13, 2026, with kernel 6.18.58.1, Python 3.12.3, PyYAML 6.0.1 and curl 8.5.0 (the lesson was first run on Kali Rolling). If `python3 -c 'import yaml'` prints `ModuleNotFoundError: No module named 'yaml'`, or `curl --version` fails, install them with the line below.

The next line changes the system, needs the internet and your sudo password, and is for WSL2 or the lab guest only:

```
sudo apt install python3-yaml curl
```

The manifests, tokens, users and secrets are made up and labeled FAKE. Kubernetes behavior in this lesson comes from the Kubernetes documentation. The evaluator and the API server here implement a stated subset of it and are not Kubernetes.

## What you'll be able to do

- Read a Kubernetes manifest and name the objects it creates and how they relate.
- Trace an API request through authentication and authorization, and predict a 401, 403 or 200.
- Evaluate Roles, ClusterRoles and their bindings to answer "can this identity do this?"
- Explain why a Pod's service account token is a credential an attacker can use, and how to limit it.

## Cluster objects

### The problem

jdoe's manifest file has five objects in it. He describes it as "the container plus some config." A reviewer needs more than that: which objects are namespaced, which identity the Pods run as, what image they pull, and what Kubernetes will do with each object once the API server accepts it.

### Objects and desired state

Kubernetes is a system for running containers across a group of machines, called nodes, and keeping them in the state you asked for. You do not start containers by hand. You send the API server objects that describe what you want, and controllers in the cluster's control plane keep working to make reality match. A manifest is a YAML (or JSON) file holding one or more of these objects. YAML is a plain-text data format like JSON that uses indentation and `key: value` lines: a line holding only `---` starts the next object, `{name: portal}` is a short inline dictionary and `[get, list]` an inline list. The teaching tools read it with PyYAML's `yaml.safe_load_all`, which returns one Python dictionary per object and never runs code from the file. Every object has a `kind`, an `apiVersion`, and `metadata` with at least a name. The `apiVersion` names the API group the kind belongs to and its version: plain `v1` is the core group (Pods, Secrets, ConfigMaps, Services), which RBAC rules write as an empty string `""`, and `apps/v1` is the `apps` group, home of Deployments.

The objects in portal-export's file are the common ones:

- A **Pod** is the smallest unit Kubernetes runs: one or more containers that share a network identity and storage, scheduled together onto one node. You rarely create Pods directly.
- A **Deployment** is an object that declares a Pod template and a number of replicas. The documentation describes the chain: creating a Deployment creates a ReplicaSet, which brings up the Pods. Changing the template makes a new ReplicaSet and moves the replicas across, which is how rolling updates and rollbacks work.
- A ServiceAccount is the identity Pods run as, covered in the third concept.
- A ConfigMap holds non-secret settings. A Service gives the Pods one stable network name.
- A Namespace groups the others, also covered in the third concept.

### Worked example: read a manifest

`objects.py` lists each object with its namespace and checks a few documented rules on the Deployment. It reads YAML and runs nothing; no controller creates anything here.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Make the lab folder ~/m24lab/k8s if it is not there yet, then work in it
mkdir -p ~/m24lab/k8s && cd ~/m24lab/k8s
# Write portal.yaml: FAKE Kubernetes manifests for portal-export (Namespace, ServiceAccount, Deployment and more)
cat > portal.yaml <<'EOF'
# FAKE manifests for portal-export on Northstar's shared cluster, December 2026 (teaching data)
apiVersion: v1
kind: Namespace
metadata: {name: portal}
---
apiVersion: v1
kind: ServiceAccount
metadata: {namespace: portal, name: portal-export}
---
apiVersion: v1
kind: ConfigMap
metadata: {namespace: portal, name: portal-export-settings}
data: {EXPORT_DIR: /app/exports, PORTAL_MODE: export}
---
apiVersion: apps/v1
kind: Deployment
metadata: {namespace: portal, name: portal-export}
spec:
  replicas: 2
  selector:
    matchLabels: {app: portal-export}
  template:
    metadata:
      labels: {app: portal-export}
    spec:
      serviceAccountName: portal-export
      containers:
      - name: export
        image: registry.lab.test/portal/portal-export:1.4.0
---
apiVersion: v1
kind: Service
metadata: {namespace: portal, name: portal-export}
spec:
  selector: {app: portal-export}
  ports: [{port: 8080}]
EOF
# Write objects.py: lists the objects in a manifest file and checks a few documented rules; reads YAML, runs nothing
cat > objects.py <<'EOF'
"""List Kubernetes objects in a manifest file and check a few documented rules. Teaching subset:
it reads YAML and runs nothing; no controller creates ReplicaSets or Pods here."""
import sys, yaml
CLUSTER_SCOPED = {'Namespace', 'ClusterRole', 'ClusterRoleBinding', 'Node', 'PersistentVolume'}
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
bad = 0
for d in docs:
    m = d['metadata']
    ns = m.get('namespace', '-' if d['kind'] in CLUSTER_SCOPED else 'MISSING')
    print('%-15s %-8s %s' % (d['kind'], ns, m['name']))
for d in docs:
    if d['kind'] != 'Deployment':
        continue
    s, name = d['spec'], d['metadata']['name']
    pod = s['template']['spec']
    sel, labels = s['selector'].get('matchLabels', {}), s['template']['metadata'].get('labels', {})
    if any(labels.get(k) != v for k, v in sel.items()):
        print('REJECT %s: .spec.selector does not match .spec.template.metadata.labels' % name)
        bad += 1
        continue
    print('Deployment %s: %d replicas from one Pod template; selector matches template labels' % (name, s['replicas']))
    print('  service account: %s' % pod.get('serviceAccountName', 'default (none set)'))
    print('  token automount: %s' % pod.get('automountServiceAccountToken', 'not set (default: mounted)'))
    for c in pod['containers']:
        print('  container %s image: %s (%s)' % (c['name'], c['image'], 'pinned by digest' if '@sha256:' in c['image'] else 'tag, can move'))
sys.exit(1 if bad else 0)
EOF
# List and check portal.yaml
python3 objects.py portal.yaml
)
```
```text
Namespace       -        portal
ServiceAccount  portal   portal-export
ConfigMap       portal   portal-export-settings
Deployment      portal   portal-export
Service         portal   portal-export
Deployment portal-export: 2 replicas from one Pod template; selector matches template labels
  service account: portal-export
  token automount: not set (default: mounted)
  container export image: registry.lab.test/portal/portal-export:1.4.0 (tag, can move)
```

The Namespace has no namespace of its own (`-`); everything else lives in `portal`. The Deployment asks for 2 replicas from one Pod template and its selector matches the template's labels. The last three lines are the review notes: the Pods run as the `portal-export` service account, nobody decided whether its token should be mounted, and the image is a tag that can move, as you saw in [How containers isolate](24-01_container-isolation.md) (Lesson 24.1).

The selector rule matters because the Deployment finds its Pods by label. A label is a key-value tag in an object's `metadata`, such as `app: portal-export`, and a selector is a query that matches labels. The documentation says a selector that does not match the template's labels is rejected by the API. One typo is enough:

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/k8s
# Make portal-typo.yaml with one label misspelled (portal-exporter)
sed 's/labels: {app: portal-export}/labels: {app: portal-exporter}/' portal.yaml > portal-typo.yaml
# Check it and show only the last line (|| true: a failed check must not stop the block)
python3 objects.py portal-typo.yaml | tail -1 || true
)
```
```text
REJECT portal-export: .spec.selector does not match .spec.template.metadata.labels
```

### Check your understanding

1. The Deployment asks for 2 replicas. Which object actually creates the two Pods, according to the documented chain?
2. Why does the review flag `image: registry.lab.test/portal/portal-export:1.4.0` even though the manifest is otherwise valid?

## API access and authorization

### The problem

Who can change portal-export once it runs? Who can read its database password? The answers are not in the Deployment. They are in a different set of objects, and they combine in ways that are easy to misread.

### Every request goes through the API server

The **API server** is the Kubernetes control plane component that receives every request to read or change cluster objects and decides whether to allow it. The documentation lists the stages in order. Authentication identifies the caller from a client certificate or a token; if a credential is presented and no module accepts it, the request is rejected with HTTP 401. Authorization checks whether a policy allows that identity to perform that action on that object; if every authorizer denies it, the answer is HTTP 403. Admission control then may change or reject requests that create or modify objects (that is [Kubernetes policy and operations](24-04_kubernetes-security.md) (Lesson 24.4)), and only then is the object stored. The API server listens on port 6443 by default, or 443 in many production clusters: the ports Shadowserver scanned.

By default the API server also accepts anonymous requests. A request that carries no credential at all is not rejected: it becomes the user `system:anonymous` in the group `system:unauthenticated` and goes on to authorization, which refuses it with 403 unless some role grants that group access. So a 401 means a credential was presented and rejected, or that an administrator turned anonymous access off with the API server flag `--anonymous-auth=false`; then a request with no credential gets 401 too. Anonymous access is also why Shadowserver's probe worked: it sent no credential, and the default ClusterRole `system:public-info-viewer`, bound to the groups `system:authenticated` and `system:unauthenticated`, lets every client read non-sensitive cluster information such as the version.

Since Kubernetes 1.34, where this feature became stable (it first appeared in 1.31), an administrator can also keep anonymous access only for health checks: an `AuthenticationConfiguration` file can allow it for `/livez`, `/readyz` and `/healthz` alone, and then an anonymous request to any other path is refused even if RBAC would allow it. A reviewer can ask for that setting; without it, anonymous requests still reach every path that RBAC allows them.

### RBAC in Kubernetes

Kubernetes clusters usually authorize with role-based access control, the model from [Authorization models](../10_Identity_and_access/10-04_authorization.md) (Lesson 10.4). Its objects come in pairs:

- A Role is a list of rules inside one namespace. A **cluster role** is the same thing without a namespace: a set of rules that can apply cluster-wide or be reused in many namespaces.
- A **role binding** grants a Role or ClusterRole to subjects inside one namespace. A ClusterRoleBinding grants a ClusterRole in every namespace. A RoleBinding may point to a ClusterRole; the rules then apply only in the binding's namespace.
- Each rule names `apiGroups`, `resources` (including subresources such as `pods/log` or `pods/exec`), `verbs` such as get, list, create and delete, and optionally `resourceNames` to limit it to named objects.
- Subjects are Users, Groups and ServiceAccounts. Kubernetes stores no User or Group objects: those names come from whatever authenticated the request, such as a client certificate.

Two facts from the documentation shape every review. First, permissions are purely additive: there are no deny rules, so the only way to remove access is to remove whatever grants it, and one forgotten binding is enough. Second, wildcards in resources and verbs can grant far more than intended. The documentation also guards against climbing: to create a role with more power than you hold you need the `escalate` verb, and to bind a role you do not hold you need `bind`. A third verb, `impersonate`, lets a subject act as another user, group or service account and gain its rights. A `*` in verbs includes all three. A reviewer flags any rule that grants those, or reads all secrets (`get`, `list` or `watch` on Secrets without `resourceNames`: a list answer carries every value), or execs into Pods.

### Worked example: evaluate the cluster's RBAC

`rbac.py` evaluates a stated subset of these rules offline. `can-i` answers one question and names the binding that allows it; `risky` lists rules that use wildcards, read every secret, exec into Pods or name the escalation verbs `escalate`, `bind` or `impersonate` (a `*` verb is reported as `wildcard`).

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/k8s
# Write rbac.yaml: FAKE Roles, ClusterRoles and their bindings on the shared cluster
cat > rbac.yaml <<'EOF'
# FAKE RBAC objects on the shared cluster (teaching data)
kind: Role
metadata: {namespace: portal, name: export-runner}
rules:
- {apiGroups: [""], resources: [configmaps], verbs: [get, list]}
- {apiGroups: [""], resources: [secrets], resourceNames: [portal-db], verbs: [get]}
---
kind: RoleBinding
metadata: {namespace: portal, name: export-runner}
subjects: [{kind: ServiceAccount, name: portal-export, namespace: portal}]
roleRef: {kind: Role, name: export-runner}
---
kind: Role
metadata: {namespace: portal, name: deployer}
rules:
- {apiGroups: [apps], resources: [deployments], verbs: [get, list, create, update, patch, delete]}
- {apiGroups: [""], resources: [pods, pods/log], verbs: [get, list]}
---
kind: RoleBinding
metadata: {namespace: portal, name: jdoe-deployer}
subjects: [{kind: User, name: jdoe}]
roleRef: {kind: Role, name: deployer}
---
kind: ClusterRole
metadata: {name: debug-read-all}
rules:
- {apiGroups: ["*"], resources: ["*"], verbs: [get, list, watch]}
---
kind: ClusterRoleBinding
metadata: {name: jdoe-debug}
subjects: [{kind: Group, name: "system:serviceaccounts:portal"}]
roleRef: {kind: ClusterRole, name: debug-read-all}
---
kind: Role
metadata: {namespace: research, name: data-reader}
rules:
- {apiGroups: [""], resources: [configmaps], verbs: [get, list]}
- {apiGroups: [""], resources: [secrets], resourceNames: [research-db], verbs: [get]}
---
kind: RoleBinding
metadata: {namespace: research, name: dana-reader}
subjects: [{kind: User, name: dana}]
roleRef: {kind: Role, name: data-reader}
EOF
# Write rbac.py: an offline teaching evaluator for a subset of Kubernetes RBAC, with can-i, who-can and risky commands
cat > rbac.py <<'EOF'
"""Offline teaching evaluator for a SUBSET of Kubernetes RBAC: Roles, ClusterRoles, RoleBindings and
ClusterRoleBindings; rules with apiGroups, resources (subresources such as pods/exec), verbs and
resourceNames; '*' wildcards; subjects User, Group and ServiceAccount, and the anonymous user
system:anonymous, who is only in the group system:unauthenticated. RBAC only adds permissions;
there are no deny rules. Not covered: aggregated ClusterRoles, nonResourceURLs, other authorizers,
the escalate/bind checks themselves. It is NOT the real API server.
Usage: rbac.py FILE can-i USER VERB RESOURCE NAMESPACE [NAME] | who-can VERB RESOURCE NAMESPACE | risky"""
import sys, yaml
GROUP = {'pods': '', 'pods/exec': '', 'pods/log': '', 'secrets': '', 'configmaps': '', 'services': '',
         'serviceaccounts': '', 'deployments': 'apps', 'roles': 'rbac.authorization.k8s.io',
         'rolebindings': 'rbac.authorization.k8s.io', 'clusterroles': 'rbac.authorization.k8s.io',
         'clusterrolebindings': 'rbac.authorization.k8s.io'}
def load(path):
    docs = [d for d in yaml.safe_load_all(open(path)) if d]
    roles = {(d['kind'], d['metadata'].get('namespace'), d['metadata']['name']): d.get('rules', [])
             for d in docs if d['kind'] in ('Role', 'ClusterRole')}
    return roles, [d for d in docs if d['kind'] in ('RoleBinding', 'ClusterRoleBinding')]
def groups_of(user):
    if user == 'system:anonymous':
        return ['system:unauthenticated']
    g = ['system:authenticated']
    if user.startswith('system:serviceaccount:'):
        g += ['system:serviceaccounts', 'system:serviceaccounts:' + user.split(':')[2]]
    return g
def subject_match(s, user, groups, bns):
    if s['kind'] == 'User': return s['name'] == user
    if s['kind'] == 'Group': return s['name'] in groups
    return user == 'system:serviceaccount:%s:%s' % (s.get('namespace', bns), s['name'])
def rule_match(r, verb, res, name):
    return ((GROUP[res] in r.get('apiGroups', []) or '*' in r.get('apiGroups', []))
            and (res in r.get('resources', []) or '*' in r.get('resources', []))
            and (verb in r.get('verbs', []) or '*' in r.get('verbs', []))
            and (not r.get('resourceNames') or name in r['resourceNames']))
def grants(roles, b, verb, res, ns, name):
    bns, ref = b['metadata'].get('namespace'), b['roleRef']
    if b['kind'] == 'RoleBinding' and bns != ns:
        return False
    rules = roles.get((ref['kind'], bns if ref['kind'] == 'Role' else None, ref['name']), [])
    return any(rule_match(r, verb, res, name) for r in rules)
def label(b):
    ns = b['metadata'].get('namespace')
    return '%s %s -> %s %s' % (b['kind'], (ns + '/' if ns else '') + b['metadata']['name'], b['roleRef']['kind'], b['roleRef']['name'])
def why(roles, binds, user, verb, res, ns, name=None):
    g = groups_of(user)
    for b in binds:
        if any(subject_match(s, user, g, b['metadata'].get('namespace')) for s in b['subjects']) and grants(roles, b, verb, res, ns, name):
            return label(b)
    return None
if __name__ == '__main__':
    roles, binds = load(sys.argv[1])
    cmd, a = sys.argv[2], sys.argv[3:]
    if cmd == 'can-i':
        w = why(roles, binds, *a)
        print('%-44s %-6s %-11s %-8s %-11s %s' % (a[0], a[1], a[2], a[3], a[4] if len(a) > 4 else '(all)', 'yes via ' + w if w else 'no'))
    elif cmd == 'who-can':
        for b in binds:
            if grants(roles, b, a[0], a[1], a[2], None):
                print('%s: %s' % (label(b), ', '.join('%s %s' % (s['kind'], s['name']) for s in b['subjects'])))
    elif cmd == 'risky':
        for (kind, ns, name), rules in sorted(roles.items(), key=lambda x: (x[0][0], x[0][1] or '', x[0][2])):
            for r in rules:
                why_ = []
                if '*' in r.get('resources', []) or '*' in r.get('verbs', []) or '*' in r.get('apiGroups', []): why_.append('wildcard')
                if ('secrets' in r.get('resources', []) or '*' in r.get('resources', [])) and set(r.get('verbs', [])) & {'get', 'list', 'watch', '*'} and not r.get('resourceNames'): why_.append('reads all secrets')
                if 'pods/exec' in r.get('resources', []): why_.append('exec into pods')
                if set(r.get('verbs', [])) & {'escalate', 'bind', 'impersonate'}: why_.append('escalation verb')
                if why_:
                    used = [label(b) for b in binds if b['roleRef']['kind'] == kind and b['roleRef']['name'] == name]
                    print('%s %s%s: %s; used by %s' % (kind, (ns + '/') if ns else '', name, ', '.join(why_), '; '.join(used) or 'nothing'))
EOF
# Keep the portal-export service account's user name in SA
SA=system:serviceaccount:portal:portal-export
# Can the service account get the secret portal-db in namespace portal?
python3 rbac.py rbac.yaml can-i $SA get secrets portal portal-db
# Can it list every secret in portal?
python3 rbac.py rbac.yaml can-i $SA list secrets portal
# Can it get the secret research-db in namespace research?
python3 rbac.py rbac.yaml can-i $SA get secrets research research-db
# Can jdoe delete deployments in portal?
python3 rbac.py rbac.yaml can-i jdoe delete deployments portal
# Can jdoe get the secret portal-db?
python3 rbac.py rbac.yaml can-i jdoe get secrets portal portal-db
# Print a heading
echo "--- risky rules"
# List the rules rbac.py flags as risky
python3 rbac.py rbac.yaml risky
)
```
```text
system:serviceaccount:portal:portal-export   get    secrets     portal   portal-db   yes via RoleBinding portal/export-runner -> Role export-runner
system:serviceaccount:portal:portal-export   list   secrets     portal   (all)       yes via ClusterRoleBinding jdoe-debug -> ClusterRole debug-read-all
system:serviceaccount:portal:portal-export   get    secrets     research research-db yes via ClusterRoleBinding jdoe-debug -> ClusterRole debug-read-all
jdoe                                         delete deployments portal   (all)       yes via RoleBinding portal/jdoe-deployer -> Role deployer
jdoe                                         get    secrets     portal   portal-db   no
--- risky rules
ClusterRole debug-read-all: wildcard, reads all secrets; used by ClusterRoleBinding jdoe-debug -> ClusterRole debug-read-all
```

The first line is what jdoe intended: portal-export may get one secret, `portal-db`, through its own Role. The next two are what he did not intend. Through the `jdoe-debug` ClusterRoleBinding, the same service account can list every secret in `portal` and read `research-db` in dana's namespace. On a real API server, list on Secrets returns every Secret in full, values included, so it is as good as get on all of them. The binding's subject is the group `system:serviceaccounts:portal`, which means every service account in the namespace, and its ClusterRole is "read everything." jdoe himself can delete deployments but cannot read the secret, which is correct. `risky` points straight at the problem.

### Worked example: 401, 403 and 200

`apiserver.py` is a FAKE, read-only API server on 127.0.0.1:24300. It authenticates the labeled tokens in `tokens.json`, treats a request with no token as `system:anonymous`, authorizes with `rbac.py` and serves made-up objects. Real tokens are signed credentials; these are labels.

The block starts the server in the background with `&`, keeps its PID in `APID`, waits up to 5 seconds until something accepts a connection on port 24300 (`exec 3<>/dev/tcp/...` is bash opening a TCP connection), and stops the server at the end with `kill $APID`. It leaves out `set -e` on purpose, so a failed call never skips that `kill`. The `call` function sends one request: `${1:+-H "Authorization: Bearer $1"}` adds the header only when the first argument is not empty, and `-w` prints the HTTP status after the body. If port 24300 is already in use, the new server stops at once and `apiserver.log` ends with `OSError: [Errno 98] Address already in use`. The calls then reach whatever holds the port: an `apiserver.py` left over from an interrupted run answers as usual, and a program that does not speak HTTP gives `[HTTP 000]` for every call, as in the course's test. Find the holder with `ss -ltnp | grep 24300`; if it is a leftover server, stop it with `pkill -f apiserver.py` (which stops every process whose command line contains that name) and run the block again. If nothing is listening at all, every call prints `[HTTP 000]`: read `apiserver.log` for the Python error.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/k8s
# Write tokens.json: FAKE bearer tokens and the user each one stands for
cat > tokens.json <<'EOF'
{"_note": "FAKE bearer tokens for the teaching API server. Real tokens are signed; these are labels.",
 "FAKE-token-jdoe": "jdoe", "FAKE-token-dana": "dana",
 "FAKE-sa-portal-export": "system:serviceaccount:portal:portal-export",
 "FAKE-sa-portal-default": "system:serviceaccount:portal:default"}
EOF
# Write objects.json: the FAKE objects the API serves (secrets, configmaps, deployments per namespace)
cat > objects.json <<'EOF'
{"portal": {"secrets": {"portal-db": {"password": "RkFLRS1wb3J0YWwtZGItcGFzcy0wMDAw"}},
            "configmaps": {"portal-export-settings": {"EXPORT_DIR": "/app/exports"}},
            "deployments": {"portal-export": {"replicas": 2}}},
 "research": {"secrets": {"research-db": {"password": "RkFLRS1yZXNlYXJjaC1kYi1wYXNzLTAwMDA="}},
              "configmaps": {"research-settings": {"OWNER": "dana"}}}}
EOF
# Write apiserver.py: a FAKE read-only Kubernetes-style API on 127.0.0.1 that checks tokens and authorizes with rbac.py
cat > apiserver.py <<'EOF'
"""A FAKE, read-only Kubernetes-style API for teaching, on 127.0.0.1 only. Authenticates bearer
tokens from tokens.json (401 if a token is sent but unknown); a request with no Authorization
header is anonymous (system:anonymous), as on a default API server. Authorizes with rbac.py
(403 if no binding allows), then serves GET /api/v1/namespaces/NS/RES[/NAME] and
/apis/apps/v1/namespaces/NS/deployments[/NAME]."""
import http.server, json, sys
import rbac
rbac_file, port = sys.argv[1], int(sys.argv[2])
class H(http.server.BaseHTTPRequestHandler):
    def reply(self, code, body):
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write((json.dumps(body) + '\n').encode())
    def do_GET(self):
        tokens = json.load(open('tokens.json'))
        auth = self.headers.get('Authorization', '')
        if not auth:
            user = 'system:anonymous'
        else:
            user = tokens.get(auth[7:]) if auth.startswith('Bearer ') and not auth[7:].startswith('_') else None
        if not user:
            return self.reply(401, {'kind': 'Status', 'code': 401, 'reason': 'Unauthorized'})
        p = self.path.strip('/').split('/')
        i = p.index('namespaces')
        ns, res, name = p[i + 1], p[i + 2], (p[i + 3] if len(p) > i + 3 else None)
        verb = 'get' if name else 'list'
        roles, binds = rbac.load(rbac_file)
        if not rbac.why(roles, binds, user, verb, res, ns, name):
            return self.reply(403, {'kind': 'Status', 'code': 403, 'reason': 'Forbidden',
                                    'message': '%s cannot %s %s in namespace %s' % (user, verb, res, ns)})
        store = json.load(open('objects.json')).get(ns, {}).get(res, {})
        if name:
            return self.reply(200, {'name': name, 'data': store[name]}) if name in store else self.reply(404, {'code': 404})
        return self.reply(200, {'items': sorted(store)})
    def log_message(self, *a): pass
http.server.HTTPServer(('127.0.0.1', port), H).serve_forever()
EOF
# Start the API on port 24300 in the background (&), output to apiserver.log
python3 apiserver.py rbac.yaml 24300 > apiserver.log 2>&1 &
# Keep its process ID in APID
APID=$!
# Wait up to 50 x 0.1 s until the port accepts a connection
for i in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/24300) 2>/dev/null && break; sleep 0.1; done
# Keep the API address in A
A=http://127.0.0.1:24300
# Define call: request a path with a bearer token (none if the token is empty) and print the body and HTTP status
call() { curl -s --noproxy '*' -w '  [HTTP %{http_code}]\n' ${1:+-H "Authorization: Bearer $1"} "$A$2"; }
# Print a heading, then list portal's secrets with no token (anonymous)
echo "--- no token";            call "" /api/v1/namespaces/portal/secrets
# Print a heading, then try a token the server does not know
echo "--- unknown token";       call FAKE-token-unknown /api/v1/namespaces/portal/secrets
# Print a heading, then read portal-db as jdoe
echo "--- jdoe reads a secret";  call FAKE-token-jdoe /api/v1/namespaces/portal/secrets/portal-db
# Print a heading, then list portal's deployments as jdoe
echo "--- jdoe lists deployments"; call FAKE-token-jdoe /apis/apps/v1/namespaces/portal/deployments
# Stop the API and wait for it to exit
kill $APID; wait $APID 2>/dev/null || true
)
```
```text
--- no token
{"kind": "Status", "code": 403, "reason": "Forbidden", "message": "system:anonymous cannot list secrets in namespace portal"}
  [HTTP 403]
--- unknown token
{"kind": "Status", "code": 401, "reason": "Unauthorized"}
  [HTTP 401]
--- jdoe reads a secret
{"kind": "Status", "code": 403, "reason": "Forbidden", "message": "jdoe cannot get secrets in namespace portal"}
  [HTTP 403]
--- jdoe lists deployments
{"items": ["portal-export"]}
  [HTTP 200]
```

No token: the request was not rejected. It became `system:anonymous`, no binding allows that user to list secrets, and authorization answered 403 naming the anonymous user. An unknown token is different: a credential was presented and failed, so the answer was 401 and the request never reached authorization. jdoe's token authenticated, but no binding lets him read secrets: 403. Listing deployments in `portal` is allowed by his Role: 200. Read the two failure codes carefully when you troubleshoot. 401 means "the credential you sent is not valid," 403 means "I know who you are, and the answer is no." A 403 that names `system:anonymous` usually means your client sent no credential at all.

The picture sets the manifest's objects next to the path each request took in the last worked example.

![Left: the objects in portal.yaml and what Kubernetes does with them. The Deployment portal-export asks for 2 replicas; creating it creates a ReplicaSet, which brings up the two Pods. The Pods run as the service account portal-export, and with automountServiceAccountToken not set each Pod gets its token mounted at /var/run/secrets/kubernetes.io/serviceaccount/token. Right: every request goes through the API server in order. Authentication: a presented token the server does not know gets 401; no token at all becomes system:anonymous. Authorization by RBAC: no binding allows it, 403, as for the anonymous list of secrets and for jdoe reading portal-db. Admission control runs only for changes. Allowed: jdoe listing deployments in portal got 200](assets/24-03-objects.svg)

### Check your understanding

3. The service account could read `research-db` even though no Role mentions the research namespace. Which object made that possible, and why did it cover every service account in `portal`?
4. A teammate says "add a deny rule for research secrets." Why will that not work in Kubernetes RBAC, and what should be done instead?

## Namespaces and service accounts

### The problem

portal-export never calls the Kubernetes API. Nobody thought about its service account at all. That is exactly why its token matters.

### Kubernetes namespaces

A **Kubernetes namespace** is a named scope inside one cluster that groups objects: names must be unique within a namespace but not across them, and Roles, RoleBindings and quotas apply per namespace. It is not the Linux kernel namespace from [How containers isolate](24-01_container-isolation.md) (Lesson 24.1). Pods in two Kubernetes namespaces can still share a node and a kernel, and by default can reach each other over the network. A Kubernetes namespace is a boundary for names and policy only to the extent that RBAC, network policy and quotas make it one. Some objects, such as Nodes and PersistentVolumes, are in no namespace at all. Every cluster starts with `default`, `kube-system` (the system's own objects), `kube-public` (readable by everyone, including unauthenticated clients) and `kube-node-lease`.

### Service accounts and their tokens

A service account (the course's term from Module 1, here a Kubernetes object) is a non-human identity scoped to one namespace. Its user name in RBAC is `system:serviceaccount:<namespace>:<name>`, and it belongs to the groups `system:serviceaccounts` and `system:serviceaccounts:<namespace>`. Kubernetes creates a `default` service account in every namespace, and a Pod that names none uses it. With RBAC on, `default` has no permissions beyond API discovery, until someone binds something to it or to its groups, as `jdoe-debug` did.

By default Kubernetes gives each Pod its service account's credentials automatically: a token at `/var/run/secrets/kubernetes.io/serviceaccount/token`. The kubelet gets this token through the TokenRequest API. It is bound to the Pod: it expires when the Pod is deleted or after its lifetime (1 hour by default), and the kubelet refreshes it before then. The API server can also extend the life of these mounted tokens up to a year (its `--service-account-extend-token-expiration` setting), so do not count on a stolen token dying within the hour; deleting the Pod expires it. Older clusters also stored long-lived tokens in Secrets. Kubernetes stopped creating those automatically in 1.24, and since 1.29 (stable since 1.30) an unused one is marked invalid after a year by default and removed a year later. But anyone who can run code in the Pod can read that file and present it as a bearer token. To stop the mount, set `automountServiceAccountToken: false` on the ServiceAccount or the Pod spec; if both are set, the Pod spec wins.

### Worked example: steal and use a pod's token

`podfs.py` follows that documented rule to decide whether the Pods get a token, and writes a fake Pod filesystem. The block then plays an attacker who has found a code execution bug in portal-export: read the token, call the API. Then it applies the two fixes and checks again.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/k8s
# Write podfs.py: writes a fake pod filesystem showing whether the service account token gets mounted (Pod spec setting first, then the ServiceAccount's)
cat > podfs.py <<'EOF'
"""Model what a Deployment's Pods would get mounted for their service account, following the
documented rule: automountServiceAccountToken on the Pod spec wins, then the ServiceAccount's,
otherwise the token is mounted. Writes a fake pod filesystem; nothing runs."""
import json, os, shutil, sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
out = sys.argv[2]
tokens = {v: k for k, v in json.load(open('tokens.json')).items() if not k.startswith('_')}
dep = next(d for d in docs if d['kind'] == 'Deployment')
ns, pod = dep['metadata']['namespace'], dep['spec']['template']['spec']
sa_name = pod.get('serviceAccountName', 'default')
sa = next((d for d in docs if d['kind'] == 'ServiceAccount' and d['metadata']['name'] == sa_name), {})
mount = pod.get('automountServiceAccountToken', sa.get('automountServiceAccountToken', True))
shutil.rmtree(out, ignore_errors=True)
d = os.path.join(out, 'var/run/secrets/kubernetes.io/serviceaccount')
os.makedirs(d)
if mount:
    open(os.path.join(d, 'token'), 'w').write(tokens['system:serviceaccount:%s:%s' % (ns, sa_name)])
    open(os.path.join(d, 'namespace'), 'w').write(ns)
print('pod of %s/%s, service account %s: token %s' % (ns, dep['metadata']['name'], sa_name, 'mounted' if mount else 'not mounted'))
EOF
# Make the fake pod filesystem for portal.yaml in pod-fs
python3 podfs.py portal.yaml pod-fs
# Start the API in the background again
python3 apiserver.py rbac.yaml 24300 > apiserver.log 2>&1 &
# Keep its process ID in APID
APID=$!
# Stop the API when the block ends, even if a command fails
trap 'kill $APID 2>/dev/null || true' EXIT
# Wait up to 50 x 0.1 s until the port accepts a connection
for i in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/24300) 2>/dev/null && break; sleep 0.1; done
# Print a heading
echo "--- an attacker with code execution in the pod"
# Read the mounted token, as code running in the pod could
T=$(cat pod-fs/var/run/secrets/kubernetes.io/serviceaccount/token)
# List research's secrets with that token (-s quiet, -w adds the HTTP status, no proxy for 127.0.0.1)
curl -s --noproxy '*' -w '  [HTTP %{http_code}]\n' -H "Authorization: Bearer $T" http://127.0.0.1:24300/api/v1/namespaces/research/secrets
# Read the secret research-db with it
curl -s --noproxy '*' -w '  [HTTP %{http_code}]\n' -H "Authorization: Bearer $T" http://127.0.0.1:24300/api/v1/namespaces/research/secrets/research-db
# Stop the API and wait for it to exit
kill $APID; wait $APID 2>/dev/null || true
# Print a heading
echo "--- after the fix"
# Make rbac-fixed.yaml without the ClusterRoleBinding (delete from its kind line to the next ---)
sed '/^kind: ClusterRoleBinding/,/^---/d' rbac.yaml > rbac-fixed.yaml
# Make portal-fixed.yaml with automountServiceAccountToken: false added under serviceAccountName
sed 's/      serviceAccountName: portal-export/      serviceAccountName: portal-export\n      automountServiceAccountToken: false/' portal.yaml > portal-fixed.yaml
# Make the fake pod filesystem for the fixed manifests
python3 podfs.py portal-fixed.yaml pod-fs-fixed
# Can the service account still get research-db?
python3 rbac.py rbac-fixed.yaml can-i system:serviceaccount:portal:portal-export get secrets research research-db
)
```
```text
pod of portal/portal-export, service account portal-export: token mounted
--- an attacker with code execution in the pod
{"items": ["research-db"]}
  [HTTP 200]
{"name": "research-db", "data": {"password": "RkFLRS1yZXNlYXJjaC1kYi1wYXNzLTAwMDA="}}
  [HTTP 200]
--- after the fix
pod of portal/portal-export, service account portal-export: token not mounted
system:serviceaccount:portal:portal-export   get    secrets     research research-db no
```

The token was mounted, because nobody set otherwise. With it, the attacker listed the secrets in dana's research namespace and read `research-db`'s password (base64 of a FAKE value; [Kubernetes policy and operations](24-04_kubernetes-security.md) (Lesson 24.4) covers why base64 is not protection). The fake server's list answer shows only names to keep the output short; a real API server's list returns each Secret with its data, so the first call alone would have leaked the password. An application that never uses the API handed out a cluster credential. This block keeps `set -eu`, so it sets an EXIT trap that stops the server even if a step fails, as in [Bash scripting](../08_Scripting_automation_and_version_control/08-02_bash-scripting.md) (Lesson 8.2). For the fix, the first `sed` deletes every line from `kind: ClusterRoleBinding` through the next `---`, and the second adds an `automountServiceAccountToken: false` line under `serviceAccountName` (`\n` in the replacement means a new line). After the fix, the ClusterRoleBinding is gone and the Pod spec says `automountServiceAccountToken: false`: no token is mounted, and even the service account itself can no longer read `research-db`. Either fix alone would have stopped this attack; a review asks for both, because the next binding someone adds should not find a token waiting.

### Check your understanding

5. portal-export never calls the Kubernetes API. Why did its Pod still carry a usable credential, and which single setting stops that?
6. Two teams share a node but use different Kubernetes namespaces. Name one thing the Kubernetes namespace does separate for them and one thing it does not.

## Common mistakes

**Binding to a whole group to fix one account.** `system:serviceaccounts:portal` is every service account in the namespace, including ones created later. Bind the named service account.

**Debug permissions that never leave.** A temporary ClusterRoleBinding is permanent until someone deletes it. Put an owner and an expiry on it, and check for it in reviews.

**Leaving token automount on for Pods that never call the API.** The token is a working credential for anyone with code execution in the Pod. Turn the mount off unless the app needs it.

**Treating a Kubernetes namespace as an isolation boundary.** It scopes names and policy. Workloads in different namespaces still share nodes and, by default, the network.

**Misreading 401 and 403.** 401 means a credential was presented and rejected; 403 means authorization refused the identity. A 403 for `system:anonymous` means no credential arrived at all: fix the client, not the RBAC.

## Try it

This exercise takes about 25 minutes. Every part runs in `~/m24lab/k8s` and uses files the worked examples made: `rbac.py`, `rbac.yaml` and `rbac-fixed.yaml` (made by the steal-a-token block). If any is missing, or you changed one, rerun the worked examples' blocks in order, from "read a manifest" to "steal and use a pod's token", then come back. No part starts the fake API server, so port 24300 does not matter here. Running a part twice is safe: the parts only read files, and Part 3 rebuilds its own `rbac-try.yaml` from scratch each time.

**Part 1: What dana can read**

Purpose: practise `can-i` with `resourceNames` and see why a named-secret rule is narrow.

Do: run the block. It asks whether dana can get `research-db`, get `portal-db`, and list all secrets in `research`.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/k8s
# Can dana get research-db?
python3 rbac.py rbac-fixed.yaml can-i dana get secrets research research-db
# Can dana get portal-db?
python3 rbac.py rbac-fixed.yaml can-i dana get secrets portal portal-db
# Can dana list research's secrets?
python3 rbac.py rbac-fixed.yaml can-i dana list secrets research
)
```
```text
dana                                         get    secrets     research research-db yes via RoleBinding research/dana-reader -> Role data-reader
dana                                         get    secrets     portal   portal-db   no
dana                                         list   secrets     research (all)       no
```

Expected: three lines, `yes via RoleBinding research/dana-reader -> Role data-reader` for `research-db`, then `no` for `portal-db` and `no` for the list. Explain the third answer in one sentence.

If it differs: a `FileNotFoundError` for `rbac-fixed.yaml` means the worked examples did not all run: rerun them in order. `ModuleNotFoundError: No module named 'yaml'` means PyYAML is missing: see Before you start. A `yes` where the output above says `no` means `rbac-fixed.yaml` was changed: rerun the steal-a-token block to rebuild it.

**Part 2: Who can change and watch portal-export**

Purpose: turn the question around. `who-can` lists every binding that grants an action in a namespace, whatever its subject, which is how you find access you did not know about.

Do: run the block. It asks who can delete deployments in `portal` and who can get `pods/log` there.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/k8s
# Who can delete deployments in portal?
python3 rbac.py rbac-fixed.yaml who-can delete deployments portal
# Who can read pod logs in portal?
python3 rbac.py rbac-fixed.yaml who-can get pods/log portal
)
```
```text
RoleBinding portal/jdoe-deployer -> Role deployer: User jdoe
RoleBinding portal/jdoe-deployer -> Role deployer: User jdoe
```

Expected: one line per question, both naming `RoleBinding portal/jdoe-deployer` and `User jdoe`. Say who holds each permission and whether that is what you want.

If it differs: a line naming `jdoe-debug` means the file still holds the old ClusterRoleBinding: check that you typed `rbac-fixed.yaml`, not `rbac.yaml`, or rebuild it as in Part 1.

**Part 3: Judge a "narrower" debug binding**

Purpose: check whether binding a ClusterRole through a RoleBinding really narrows access, and decide whether to accept it.

Do: someone proposes a RoleBinding in `research` that grants `debug-read-all` to the portal service-account group, instead of the old ClusterRoleBinding. The block builds `rbac-try.yaml` from `rbac-fixed.yaml` plus that binding (a labeled copy; the fixed file is not changed), then checks what it allows and what `risky` says.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/k8s
# Write rbac-try.yaml: rbac-fixed.yaml plus a RoleBinding giving every portal service account debug-read-all in research
{ cat rbac-fixed.yaml; cat <<'EOF'
---
kind: RoleBinding
metadata: {namespace: research, name: portal-debug}
subjects: [{kind: Group, name: "system:serviceaccounts:portal"}]
roleRef: {kind: ClusterRole, name: debug-read-all}
EOF
} > rbac-try.yaml
# Keep the portal-export service account's user name in SA
SA=system:serviceaccount:portal:portal-export
# Can it list research's secrets now?
python3 rbac.py rbac-try.yaml can-i $SA list secrets research
# Can it list portal's secrets?
python3 rbac.py rbac-try.yaml can-i $SA list secrets portal
# List the risky rules in the new file
python3 rbac.py rbac-try.yaml risky
)
```
```text
system:serviceaccount:portal:portal-export   list   secrets     research (all)       yes via RoleBinding research/portal-debug -> ClusterRole debug-read-all
system:serviceaccount:portal:portal-export   list   secrets     portal   (all)       no
ClusterRole debug-read-all: wildcard, reads all secrets; used by RoleBinding research/portal-debug -> ClusterRole debug-read-all
```

Expected: `yes via RoleBinding research/portal-debug` for listing secrets in `research`, `no` for `portal`, and one `risky` line for `debug-read-all` used by that binding. Decide: accept or refuse the proposal, with one reason.

If it differs: if `risky` also lists `ClusterRoleBinding jdoe-debug`, `rbac-fixed.yaml` is wrong: rebuild it as in Part 1. To undo this part, delete `rbac-try.yaml`; nothing else was changed.

**Part 4: Write the review finding**

Purpose: practise the reviewer's writing: turn the evidence into a finding jdoe can act on, and say what the teaching model's verdict does not prove.

Do: run the block to collect one more piece of evidence, before and after the fix. Then write four short lines in your notes: the rule broken, the evidence (quote lines from this part and from the worked examples), the risk, and the fix. Add one sentence on what an answer from `rbac.py` does and does not prove about a real cluster.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/k8s
# Print a heading
echo "--- who can list secrets in research, before the fix"
# Who can list research's secrets before the fix?
python3 rbac.py rbac.yaml who-can list secrets research
# Print a heading
echo "--- after the fix"
# And after it?
python3 rbac.py rbac-fixed.yaml who-can list secrets research
)
```
```text
--- who can list secrets in research, before the fix
ClusterRoleBinding jdoe-debug -> ClusterRole debug-read-all: Group system:serviceaccounts:portal
--- after the fix
```

Expected: under the first heading, one line: `ClusterRoleBinding jdoe-debug -> ClusterRole debug-read-all: Group system:serviceaccounts:portal`. Under the second heading, nothing: no binding in the fixed file lets anyone list secrets in `research` (dana's Role grants only get on `research-db`). Your finding should name `jdoe-debug` and say that the fix removed it.

If it differs: a `FileNotFoundError` means a file is missing: rerun the worked examples in order. If the second heading names any binding that lets portal service accounts read `research` secrets, the fix is incomplete, and that belongs in your finding too.

## Summary

- Kubernetes keeps the cluster at the desired state you declare in objects; a Deployment creates a ReplicaSet, which creates Pods.
- Every request goes through the API server: authentication (401 if a presented credential is rejected; no credential makes the request `system:anonymous`), authorization (403 on denial), then admission for changes.
- RBAC rules name API groups, resources, verbs and optionally resource names; bindings grant them in one namespace or cluster-wide.
- RBAC has no deny rules: one over-broad binding is enough, and the fix is to remove it.
- A Kubernetes namespace scopes names and policy; it is not a Linux namespace and not network isolation by itself.
- Pods get their service account's token by default; anyone with code execution in the Pod can use it.
- Turn off token automount for Pods that never call the API, and bind roles to named service accounts, not groups.

### Key terms

- **Pod:** the smallest unit Kubernetes runs: one or more containers scheduled together on one node, sharing a network identity and storage.
- **Deployment:** a Kubernetes object that declares a Pod template and replica count; it manages ReplicaSets, which create the Pods.
- **API server:** the control plane component that receives every request to read or change cluster objects, authenticates and authorizes it, and stores the result.
- **Cluster role:** a set of RBAC rules without a namespace, usable cluster-wide or reused in many namespaces.
- **Role binding:** an object that grants a Role or ClusterRole to subjects within one namespace.
- **Kubernetes namespace:** a named scope inside a cluster that groups objects and to which names, RBAC and quotas apply.

## Check your answers

1. **The ReplicaSet.** Creating the Deployment creates a ReplicaSet, and the ReplicaSet brings up the Pods; the Deployment manages ReplicaSets across updates.
2. **A tag can move.** The manifest is valid, but `1.4.0` can point to a different image after any push, so what runs is not fixed by what was reviewed. Pin the digest.
3. **The `jdoe-debug` ClusterRoleBinding.** It grants the read-everything ClusterRole in every namespace, and its subject is the group `system:serviceaccounts:portal`, which every service account in that namespace belongs to.
4. **RBAC is purely additive.** There is nothing to deny with; access exists only because something grants it. Remove or narrow the binding that grants it, here `jdoe-debug`.
5. **Automount is on by default.** Kubernetes gives each Pod its service account's token unless told otherwise, and the token works whether or not the app uses it. `automountServiceAccountToken: false` on the Pod spec stops the mount.
6. **Names and policy, not the kernel.** The namespace separates object names, RoleBindings and quotas. It does not separate the node's kernel, and by default not the network between their Pods.

**Try it answers.**

1. The run printed `yes via RoleBinding research/dana-reader` for `research-db`, `no` for `portal-db` and `no` for listing. **dana's rule grants only the `get` verb, and `resourceNames` limits it to `research-db`; nothing grants her list.** Even if list were added to that rule, the documentation says a list limited by `resourceNames` is allowed only when the request names that one object with a field selector, so she still could not list everything. She can read the one secret she owns without seeing what else exists.
2. The run printed `RoleBinding portal/jdoe-deployer -> Role deployer: User jdoe` for both questions. **Only jdoe, through his deployer Role.** No service account can change the Deployment, which is what you want after the fix.
3. The run printed `yes via RoleBinding research/portal-debug` for listing secrets in `research` and `no` for `portal`, and `risky` flagged `debug-read-all` as used by that binding. **The RoleBinding scoped the ClusterRole to `research`, but `research` is exactly what must stay closed.** "Narrower" did not make it right: every portal service account can still read dana's secrets. Refuse it.
4. Compare your finding with this one. **Rule:** least privilege; no workload identity may read Secrets outside its own namespace, and no binding should go to a whole service-account group. **Evidence:** the worked example printed `get secrets research research-db yes via ClusterRoleBinding jdoe-debug -> ClusterRole debug-read-all` for portal-export, and `risky` printed `ClusterRole debug-read-all: wildcard, reads all secrets`; your Part 4 run shows which bindings let anyone list `research` secrets before and after the fix. **Risk:** anyone with code execution in any `portal` Pod can read every Secret in every namespace, including `research-db`, and on a real cluster one list call returns all their values. **Fix:** delete `jdoe-debug`; if debugging access is needed, bind a narrow Role to the named user in one namespace with an owner and an expiry; set `automountServiceAccountToken: false` on portal-export. **What the verdict proves:** `rbac.py` reads only the objects in this file and a stated subset of the rules. It ignores default and aggregated ClusterRoles, other authorizers and any binding not in the file, so its `no` does not prove `no` on a real cluster; there, someone with access would check every binding on the live cluster.

## Sources and further reading

Sources checked as of November 19, 2026 (Module 24 review; first checked November 7, 2026); the anonymous-request and default-role facts on November 8, 2026; the Shadowserver figures, anonymous endpoint configuration, `resourceNames` with list, RBAC good practices and service account token lifetimes on November 13, 2026. The manifests, tokens, users and secrets are made-up teaching data, and the evaluator and API server are teaching models, not Kubernetes.

- The Shadowserver Foundation, [Over 380 000 open Kubernetes API servers](https://www.shadowserver.org/news/over-380-000-open-kubernetes-api-servers/) (May 17, 2022): the `/version` scan method on ports 6443 and 443, 381,645 of 454,729 instances answering 200 OK on May 16, 2022, the non-intrusive caveat and the recommendations.
- Kubernetes documentation, [Controlling Access to the Kubernetes API](https://kubernetes.io/docs/concepts/security/controlling-access/): authentication, authorization and admission stages, 401 and 403, and the default port.
- Kubernetes documentation, [Authenticating](https://kubernetes.io/docs/reference/access-authn-authz/authentication/): anonymous requests become `system:anonymous` in the group `system:unauthenticated`, an invalid bearer token gets 401, anonymous access is on by default, `--anonymous-auth=false` turns it off, and (stable since 1.34, first available in 1.31) an `AuthenticationConfiguration` can limit anonymous access to `/livez`, `/readyz` and `/healthz`; Users are not API objects.
- Kubernetes documentation, [Using RBAC Authorization](https://kubernetes.io/docs/reference/access-authn-authz/rbac/) (last modified August 26, 2026): Roles, ClusterRoles and bindings, rule fields, purely additive permissions, service account subjects, the `escalate` and `bind` verbs, the wildcard warning, `resourceNames` with list and watch, `""` as the core API group, and the default `system:public-info-viewer` role bound to `system:authenticated` and `system:unauthenticated`.
- Kubernetes documentation, [Role Based Access Control Good Practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/): list and watch on Secrets reveal their contents, and the risks of the `impersonate`, `escalate` and `bind` verbs and of wildcards.
- Kubernetes documentation, [Deployments](https://kubernetes.io/docs/concepts/workloads/controllers/deployment/): the Deployment, ReplicaSet and Pod chain and the selector rule.
- Kubernetes documentation, [Namespaces](https://kubernetes.io/docs/concepts/overview/working-with-objects/namespaces/): unique names per namespace, the initial namespaces and objects that are not namespaced.
- Kubernetes documentation, [Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/): Pods are non-isolated, accepting and sending all traffic, until a policy selects them.
- Kubernetes documentation, [Service Accounts](https://kubernetes.io/docs/concepts/security/service-accounts/): service accounts as namespaced non-human identities, the default service account and its permissions, and opting out of automatic credentials.
- Kubernetes documentation, [Configure Service Accounts for Pods](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/): the token path, `automountServiceAccountToken` on the ServiceAccount and the Pod (Pod wins) and bounded token lifetimes.
- Kubernetes documentation, [Managing Service Accounts](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/): TokenRequest tokens expire when the Pod is deleted or after 1 hour by default, the kubelet refreshes them, the extended expiration of up to a year, and the cleanup of legacy Secret-based tokens (from 1.29, stable since 1.30).

---

Previous: [Hardening containers](24-02_container-hardening.md) (Lesson 24.2)

[Module 24 overview](00_Module_overview.md)

Next: [Kubernetes policy and operations](24-04_kubernetes-security.md) (Lesson 24.4)
