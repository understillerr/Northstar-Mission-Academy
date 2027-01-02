# Lesson 24.3: Kubernetes objects and access

Module 24: Containers and Kubernetes · about 125 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

On May 17, 2022, the Shadowserver Foundation reported what it found when it began scanning the internet for Kubernetes API servers. It sent an HTTP GET for the `/version` path to every IPv4 address on ports 6443 and 443. On May 16, 381,645 unique addresses answered with "200 OK" and version details, out of 454,729 Kubernetes API instances it could see: nearly 84 percent. Shadowserver did no intrusive checks, so "accessible" does not mean each one was fully open. It did say this level of access was likely not intended, and it recommended putting authorization in front of the API or blocking it at the firewall.

The Kubernetes API server is the front door to a whole cluster. Every deployment, secret and permission change is a request to it. Whether a request succeeds depends on two questions the API server asks every time: who are you, and are you allowed to do this? Most of the damage in real cluster incidents comes from the answers being wrong: a server that answers too many strangers, or a permission granted far more widely than anyone meant.

Northstar's shared cluster is about to get a new tenant. Joe Doe (`jdoe`) has written the manifests for portal-export. While it was being debugged last week, somebody gave the `portal` namespace some extra access. This lesson reads those objects and those permissions the way the API server would.

## Before you start

- Complete [How containers isolate](24-01_container-isolation.md) (Lesson 24.1) and [Hardening containers](24-02_container-hardening.md) (Lesson 24.2). A Pod is built from the containers, images and settings you met there.
- Recall roles and RBAC from [Authorization models](../10_Identity_and_access/10-04_authorization.md) (Lesson 10.4), service accounts from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3) and bearer tokens from [Talking to APIs](../08_Scripting_automation_and_version_control/08-04_apis.md) (Lesson 8.4).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM as the lab guest) as an ordinary user, with Python 3, PyYAML (Ubuntu's `python3-yaml` package) and curl. The worked examples and Try it Parts 1 to 4 use no cluster and no `kubectl`, and nothing there needs user namespaces, so an Ubuntu VM that restricts them works as well as WSL2. The test system is WSL2 Ubuntu 24.04.5 LTS: every output in this lesson was confirmed there on November 13, 2026, with kernel 6.18.58.1, Python 3.12.3, PyYAML 6.0.1 and curl 8.5.0 (the lesson was first run on Kali Rolling). If `python3 -c 'import yaml'` prints `ModuleNotFoundError: No module named 'yaml'`, or `curl --version` fails, install them with the line below.

The next line changes the system, needs internet access and your sudo password, and is for WSL2 or the lab guest only:

**Linux**
```
# Install PyYAML and curl
sudo apt install python3-yaml curl
```

- For Try it Part 5 only: an internet connection once, about 2.5 GB of free disk space, about 1 GB of free memory, and Podman, which [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5) Part 7 installs. Part 5 downloads kind and `kubectl` into `~/.local/bin` and builds a real one-node cluster, with no sudo step. Its outputs were captured on December 13, 2026 in WSL2 Ubuntu 24.04.5 with Podman 4.9.3, kind v0.33.0, `kubectl` v1.37.4 and Kubernetes v1.37.0. If you can't install software, do Part 5 from the outputs shown and in Check your answers.

The manifests, tokens, users and secrets are made up and labeled FAKE. Kubernetes behavior in this lesson comes from the Kubernetes documentation. The evaluator and the API server here implement a stated subset of it and are not Kubernetes.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Read a Kubernetes manifest and name the objects it creates and how they relate.
- Trace an API request through authentication and authorization, and predict a 401, 403 or 200.
- Evaluate Roles, ClusterRoles and their bindings to answer "can this identity do this?", and confirm the answer on a real cluster with `kubectl auth can-i`.
- Explain why a Pod's service account token is a credential an attacker can use, and how to limit it.

## Cluster objects

### The problem

Joe's manifest file has five objects in it. He describes it as "the container plus some config." A reviewer needs more than that: which objects are namespaced, which identity the Pods run as, what image they pull, and what Kubernetes will do with each object once the API server accepts it.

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
        envFrom: [{configMapRef: {name: portal-export-settings}}]
        volumeMounts: [{name: db, mountPath: /run/portal-db, readOnly: true}]
      volumes: [{name: db, secret: {secretName: portal-db}}]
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

1. A classmate thinks the Deployment creates its two Pods directly. Explain which object really does, following the documented chain.
2. A developer asks why the review flagged `image: registry.lab.test/portal/portal-export:1.4.0` when the manifest is valid. Explain the concern.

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

The first line is what Joe intended: portal-export may get one secret, `portal-db`, through its own Role. That rule is narrow, but is it needed? Look at `portal.yaml` again: the Deployment mounts `portal-db` as a read-only file and gets its settings as environment variables. The kubelet, the agent on the node, puts both in place, so the program never has to ask the API for them. A right nobody uses helps only an intruder. The next two lines are what Joe did not intend. Through the `jdoe-debug` ClusterRoleBinding, the same service account can list every secret in `portal` and read `research-db` in Dana's (`dana`) namespace. On a real API server, list on Secrets returns every Secret in full, values included, so it is as good as get on all of them. The binding's subject is the group `system:serviceaccounts:portal`, which means every service account in the namespace, and its ClusterRole is "read everything." Joe himself can delete deployments but cannot read the secret through the API, which is correct. (He can still mount it into a Pod, a way round that the next lesson comes back to.) `risky` points straight at the problem.

### Worked example: 401, 403 and 200

`apiserver.py` is a FAKE, read-only API server on 127.0.0.1:24300. It authenticates the labeled tokens in `tokens.json`, treats a request with no token as `system:anonymous`, authorizes with `rbac.py` and serves made-up objects. Real tokens are signed credentials; these are labels.

The block starts the server in the background with `&`, keeps its PID in `APID`, waits up to 5 seconds until something accepts a connection on port 24300 (`exec 3<>/dev/tcp/...` is bash opening a TCP connection), and stops the server at the end with `kill $APID`. It leaves out `set -e` on purpose, so a failed call never skips that `kill`.

The `call` function sends one request: `${1:+-H "Authorization: Bearer $1"}` adds the header only when the first argument is not empty, and `-w` prints the HTTP status after the body.

If port 24300 is already in use, the new server stops at once and `apiserver.log` ends with `OSError: [Errno 98] Address already in use`. The calls then reach whatever holds the port: an `apiserver.py` left over from an interrupted run answers as usual, and a program that does not speak HTTP gives `[HTTP 000]` for every call, as in the course's test. Find the holder with `ss -ltnp | grep 24300`; if it is a leftover server, stop it with `pkill -f apiserver.py` (which stops every process whose command line contains that name) and run the block again.

If nothing is listening at all, every call prints `[HTTP 000]`: read `apiserver.log` for the Python error.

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

No token: the request was not rejected. It became `system:anonymous`, no binding allows that user to list secrets, and authorization answered 403 naming the anonymous user. An unknown token is different: a credential was presented and failed, so the answer was 401 and the request never reached authorization. Joe's token authenticated, but no binding lets him read secrets: 403. Listing deployments in `portal` is allowed by his Role: 200. Read the two failure codes carefully when you troubleshoot. 401 means "the credential you sent is not valid," 403 means "I know who you are, and the answer is no." A 403 that names `system:anonymous` usually means your client sent no credential at all.

The picture sets the manifest's objects next to the path each request took in the last worked example.

![Left: the objects in portal.yaml and what Kubernetes does with them. The Deployment portal-export asks for 2 replicas; creating it creates a ReplicaSet, which brings up the two Pods. The Pods run as the service account portal-export, and with automountServiceAccountToken not set each Pod gets its token mounted at /var/run/secrets/kubernetes.io/serviceaccount/token. Right: every request goes through the API server in order. Authentication: a presented token the server does not know gets 401; no token at all becomes system:anonymous. Authorization by RBAC: no binding allows it, 403, as for the anonymous list of secrets and for jdoe reading portal-db. Admission control runs only for changes. Allowed: jdoe listing deployments in portal got 200](assets/24-03-objects.svg)

### Check your understanding

3. The service account could read `research-db` even though no Role mentions the research namespace. Which object made that possible, and why did it cover every service account in `portal`?
4. A teammate says "add a deny rule for research secrets." Why will that not work in Kubernetes RBAC, and what should be done instead?

## Namespaces and service accounts

### The problem

portal-export never calls the Kubernetes API: it reads its password from a mounted file. Nobody thought about its service account at all. That is exactly why its token matters.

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
# Make rbac-fixed.yaml without the ClusterRoleBinding (delete from its kind line to the next ---) and without the unneeded Role export-runner and its binding (delete from line 1 to the binding's roleRef line)
sed -e '/^kind: ClusterRoleBinding/,/^---/d' -e '1,/^roleRef: {kind: Role, name: export-runner}/d' rbac.yaml > rbac-fixed.yaml
# Make portal-fixed.yaml with automountServiceAccountToken: false added under serviceAccountName
sed 's/      serviceAccountName: portal-export/      serviceAccountName: portal-export\n      automountServiceAccountToken: false/' portal.yaml > portal-fixed.yaml
# Make the fake pod filesystem for the fixed manifests
python3 podfs.py portal-fixed.yaml pod-fs-fixed
# Can the service account still get research-db?
python3 rbac.py rbac-fixed.yaml can-i system:serviceaccount:portal:portal-export get secrets research research-db
# And its own portal-db, which it reads from a mounted file?
python3 rbac.py rbac-fixed.yaml can-i system:serviceaccount:portal:portal-export get secrets portal portal-db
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
system:serviceaccount:portal:portal-export   get    secrets     portal   portal-db   no
```

The token was mounted, because nobody set otherwise. With it, the attacker listed the secrets in Dana's research namespace and read `research-db`'s password (base64 of a FAKE value; [Kubernetes policy and operations](24-04_kubernetes-security.md) (Lesson 24.4) covers why base64 is not protection). The fake server's list answer shows only names to keep the output short; a real API server's list returns each Secret with its data, so the first call alone would have leaked the password. An application that never uses the API handed out a cluster credential.

This block keeps `set -eu`, so it sets an EXIT trap that stops the server even if a step fails, as in [Bash scripting](../08_Scripting_automation_and_version_control/08-02_bash-scripting.md) (Lesson 8.2). For the fix, the first `sed` deletes every line from `kind: ClusterRoleBinding` through the next `---`, and also the first two objects of the file, the Role `export-runner` and its binding. The second adds an `automountServiceAccountToken: false` line under `serviceAccountName` (`\n` in the replacement means a new line).

After the fix, the ClusterRoleBinding is gone and the Pod spec says `automountServiceAccountToken: false`: no token is mounted, and even the service account itself can no longer read `research-db`. Its own Role is gone too, so the API has nothing left to give it. The export still works, because the password arrives as a mounted file. Done before the attack, either one would have stopped it; a review asks for both, because the next binding someone adds should not find a token waiting.

The fix closes the path through the API. Three things are still open. The bug that let the attacker run code in the export needs its own fix. The old Pods, both replicas, must be deleted, because each one's token works while that Pod exists. And the passwords aren't secret again: the attacker has `research-db`'s and can use it without Kubernetes, and `portal-db`'s lay in the Pod as a file. Replace both, and any other Secret the token read, and search the databases' own logs for their use. [Kubernetes policy and operations](24-04_kubernetes-security.md) (Lesson 24.4) works through that response.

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

This exercise takes about 25 minutes, and Part 5 about 30 more (longer the first time, while kind's node image downloads). Parts 1 to 4 run in `~/m24lab/k8s` and use files the worked examples made: `rbac.py`, `rbac.yaml` and `rbac-fixed.yaml` (made by the steal-a-token block). If any is missing, or you changed one, rerun the worked examples' blocks in order, from "read a manifest" to "steal and use a pod's token", then come back. No part starts the fake API server, so port 24300 does not matter here. Part 5 works in `~/m24lab/kind` and needs only Podman and the internet. Running Parts 1 to 4 twice is safe: they only read files, and Part 3 rebuilds its own `rbac-try.yaml` from scratch each time. Part 5 changes its cluster as it goes, so to run it again, run its last block to delete the cluster, then start again from its second block.

**Part 1: What Dana can read**

Purpose: practice `can-i` with `resourceNames` and see why a named-secret rule is narrow.

Do: run the block. It asks whether Dana can get `research-db`, get `portal-db`, and list all secrets in `research`.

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

Purpose: practice the reviewer's writing: turn the evidence into a finding Joe can act on, and say what the teaching model's verdict does not prove.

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

Expected: under the first heading, one line: `ClusterRoleBinding jdoe-debug -> ClusterRole debug-read-all: Group system:serviceaccounts:portal`. Under the second heading, nothing: no binding in the fixed file lets anyone list secrets in `research` (`dana`'s Role grants only get on `research-db`). Your finding should name `jdoe-debug` and say that the fix removed it.

If it differs: a `FileNotFoundError` means a file is missing: rerun the worked examples in order. If the second heading names any binding that lets portal service accounts read `research` secrets, the fix is incomplete, and that belongs in your finding too.

**Part 5: Check the finding on a real cluster with kind**

Purpose: `rbac.py` is a teaching model, and Part 4's finding ends by saying that a `no` from the model does not prove `no` on a real cluster. Here you close that gap. **kind** is a free tool from the Kubernetes project's own developers that runs local Kubernetes clusters with containers as the "nodes"; it was built for testing Kubernetes itself. Here the whole cluster is one container on your machine. You build a one-node cluster with it, load the same `jdoe-debug` binding and the `research-db` secret, and ask the real API server the questions you asked `rbac.py`. Then you take the token out of a real Pod, use it with curl the way the worked example did with the fake server, and apply both fixes.

Do: this part needs the internet once, about 2.5 GB of free disk space (the 943 MB node image, and about 1.2 GB the running node writes) and about 1 GB of free memory while the cluster runs (the node used about 530 MB on the course's test PC), and Podman, which [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5) Part 7 installs. kind normally uses Docker; its documentation supports rootless Podman too, so everything here runs as your ordinary user with no sudo step, and the API server listens only on `127.0.0.1`. kind's rootless page asks for cgroup v2 (WSL2 Ubuntu 24.04 has it: `podman info --format '{{.Host.CgroupsVersion}}'` prints `v2`) and for systemd to hand the `cpu` controller to user services, which systemd 252 and later do by default (Ubuntu 24.04 has 255).

The first block installs `kind` and `kubectl`, the Kubernetes command-line client, as two single files in `~/.local/bin`. Each download is checked against the checksum its project publishes, as the kind and Kubernetes install pages show.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Make a download folder and the folder for your own programs, then work in the download folder
mkdir -p ~/m24lab/kind/dl ~/.local/bin && cd ~/m24lab/kind/dl
# Download kind v0.33.0 and the checksum file its project publishes next to it
curl -fsSLo kind https://kind.sigs.k8s.io/dl/v0.33.0/kind-linux-amd64
# The checksum file for that download
curl -fsSLo kind.sha256sum https://kind.sigs.k8s.io/dl/v0.33.0/kind-linux-amd64.sha256sum
# Check the download against it (prints "kind: OK"; a mismatch stops the block)
echo "$(cut -d' ' -f1 kind.sha256sum)  kind" | sha256sum --check
# Download kubectl v1.37.4: Kubernetes says kubectl must be within one minor version of the cluster, which runs v1.37.0
curl -fsSLO https://dl.k8s.io/release/v1.37.4/bin/linux/amd64/kubectl
# The checksum for that download
curl -fsSLO https://dl.k8s.io/release/v1.37.4/bin/linux/amd64/kubectl.sha256
# Check kubectl the way the Kubernetes install page does
echo "$(cat kubectl.sha256)  kubectl" | sha256sum --check
# Put both in ~/.local/bin, executable (no sudo: it is your own folder)
install -m 0755 kind kubectl ~/.local/bin/
# Show the versions
~/.local/bin/kind version
# kubectl's own version only (no cluster yet)
~/.local/bin/kubectl version --client
)
```
```text
kind: OK
kubectl: OK
kind v0.33.0 go1.26.7 linux/amd64
Client Version: v1.37.4
Kustomize Version: v5.8.1
```

The second block makes the cluster. A small kind config file, `m24.yaml`, names it `m24` and fixes the API server's address and port, `127.0.0.1:24443`, so the later blocks can name them; by default kind picks a random port. kind writes kubectl's settings for the new cluster into `~/.kube/config` and switches kubectl to it, which `current-context` confirms. The first run downloads kind's node image, `kindest/node:v1.37.0`, about 390 MB to download and 943 MB once unpacked. On the course's test PC that first download took 18 minutes; with the image already there, the block took 45 seconds.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Find kind and kubectl in ~/.local/bin
export PATH=$HOME/.local/bin:$PATH
# Tell kind to make its node containers with Podman, not Docker
export KIND_EXPERIMENTAL_PROVIDER=podman
# Work in the kind lab folder
cd ~/m24lab/kind
# Write m24.yaml: one control-plane node, API server on 127.0.0.1 port 24443 only
cat > m24.yaml <<'YAML'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: m24
networking:
  apiServerAddress: "127.0.0.1"
  apiServerPort: 24443
YAML
# Make the cluster (the first time downloads the node image); kind's progress goes to create.log
kind create cluster --config m24.yaml > create.log 2>&1
# Show which cluster kubectl now talks to
kubectl config current-context
# Wait until the node reports Ready (at most 3 minutes)
kubectl wait --for=condition=Ready node/m24-control-plane --timeout=180s
# List the node with its Kubernetes version
kubectl get nodes
# Show the node container in Podman and the port it publishes
podman ps --filter name=m24 --format '{{.Names}} {{.Ports}}'
)
```
```text
kind-m24
node/m24-control-plane condition met
NAME                STATUS   ROLES           AGE   VERSION
m24-control-plane   Ready    control-plane   21s   v1.37.0
m24-control-plane 127.0.0.1:24443->6443/tcp
```

The third block writes `real.yaml`: the objects from `rbac.yaml` that matter to the finding, now as a real cluster needs them (with `apiVersion` lines, the two namespaces, the service account and a FAKE `research-db` secret). Then it asks the API server, not a model, with `kubectl auth can-i`. You are the cluster's administrator, so `--as` lets you ask on behalf of another user or service account (impersonation, which kubectl's documentation describes for exactly this use).

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Find kubectl in ~/.local/bin
export PATH=$HOME/.local/bin:$PATH
# Work in the kind lab folder
cd ~/m24lab/kind
# Write real.yaml: the namespaces, service account, secret and RBAC objects from rbac.yaml, with the apiVersion lines a real cluster needs
cat > real.yaml <<'YAML'
# FAKE objects from rbac.yaml, written for a real cluster (teaching data)
apiVersion: v1
kind: Namespace
metadata: {name: portal}
---
apiVersion: v1
kind: Namespace
metadata: {name: research}
---
apiVersion: v1
kind: ServiceAccount
metadata: {namespace: portal, name: portal-export}
---
apiVersion: v1
kind: Secret
metadata: {namespace: research, name: research-db}
stringData: {password: FAKE-research-db-pass-0000}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: debug-read-all}
rules:
- {apiGroups: ["*"], resources: ["*"], verbs: [get, list, watch]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: jdoe-debug}
subjects: [{kind: Group, name: "system:serviceaccounts:portal", apiGroup: rbac.authorization.k8s.io}]
roleRef: {kind: ClusterRole, name: debug-read-all, apiGroup: rbac.authorization.k8s.io}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {namespace: research, name: data-reader}
rules:
- {apiGroups: [""], resources: [secrets], resourceNames: [research-db], verbs: [get]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {namespace: research, name: dana-reader}
subjects: [{kind: User, name: dana, apiGroup: rbac.authorization.k8s.io}]
roleRef: {kind: Role, name: data-reader, apiGroup: rbac.authorization.k8s.io}
YAML
# Send the objects to the API server
kubectl apply -f real.yaml
# Define ask: print who, what and where, then the API server's yes or no (|| true: a "no" exits 1 and must not stop the block)
ask() { printf '%-44s %-27s %-9s ' "$1" "$2 $3" "$4"; kubectl auth can-i "$2" "$3" -n "$4" --as="$1" || true; }
# Print a heading
echo "--- kubectl auth can-i on the real cluster"
# Can portal-export get research-db?
ask system:serviceaccount:portal:portal-export get secrets/research-db research
# Can it list every secret in research?
ask system:serviceaccount:portal:portal-export list secrets research
# Can portal's default service account, which nobody gave anything, list them too?
ask system:serviceaccount:portal:default list secrets research
# Can portal-export delete research-db?
ask system:serviceaccount:portal:portal-export delete secrets/research-db research
# Can dana get research-db?
ask dana get secrets/research-db research
# Can dana list research's secrets?
ask dana list secrets research
)
```
```text
namespace/portal created
namespace/research created
serviceaccount/portal-export created
secret/research-db created
clusterrole.rbac.authorization.k8s.io/debug-read-all created
clusterrolebinding.rbac.authorization.k8s.io/jdoe-debug created
role.rbac.authorization.k8s.io/data-reader created
rolebinding.rbac.authorization.k8s.io/dana-reader created
--- kubectl auth can-i on the real cluster
system:serviceaccount:portal:portal-export   get secrets/research-db     research  yes
system:serviceaccount:portal:portal-export   list secrets                research  yes
system:serviceaccount:portal:default         list secrets                research  yes
system:serviceaccount:portal:portal-export   delete secrets/research-db  research  no
dana                                         get secrets/research-db     research  yes
dana                                         list secrets                research  no
```

The real API server agrees with `rbac.py` on every question `rbac.py` was asked: portal-export can read `research-db` through `jdoe-debug`, and Dana can get her one secret but not list. The third line is the one to remember: portal's `default` service account, which nobody gave anything, can list `research`'s secrets too, because the binding names the whole group `system:serviceaccounts:portal`. `delete` is `no` because `debug-read-all` grants only get, list and watch. kubectl prints `no` and exits with status 1 for a refusal, which is why `ask` ends with `|| true`.

The fourth block plays the worked example's attacker on the real cluster. A Pod named `export-shell` stands in for portal-export: same service account, but a small busybox image with a shell, since portal-export's own image is made up. `kubectl exec` reading the token file is what code execution in the Pod would do. The block then calls the API server three ways, checking its certificate with the cluster's CA from `~/.kube/config` instead of turning checks off.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Find kubectl in ~/.local/bin
export PATH=$HOME/.local/bin:$PATH
# Work in the kind lab folder
cd ~/m24lab/kind
# Write shell-pod.yaml: a stand-in for a portal-export Pod, same service account, a small image with a shell
cat > shell-pod.yaml <<'YAML'
apiVersion: v1
kind: Pod
metadata: {namespace: portal, name: export-shell}
spec:
  serviceAccountName: portal-export
  containers:
  - {name: shell, image: docker.io/library/busybox:1.37.0, command: [sleep, "3600"]}
YAML
# Start the Pod
kubectl apply -f shell-pod.yaml
# Wait until it runs (the first time downloads busybox, about 2 MB)
kubectl wait -n portal --for=condition=Ready pod/export-shell --timeout=180s
# Play the attacker with code execution in the Pod: read the mounted token
T=$(kubectl exec -n portal export-shell -- cat /var/run/secrets/kubernetes.io/serviceaccount/token)
# Keep a copy for the fix block
echo "$T" > stolen.token
# Decode the token's middle part (a JWT payload) and print whose it is, which Pod it is bound to and how long it lasts
python3 - "$T" <<'PY'
import base64, json, sys
p = sys.argv[1].split('.')[1]
c = json.loads(base64.urlsafe_b64decode(p + '=' * (-len(p) % 4)))
print('token for', c['sub'], '| bound to pod', c['kubernetes.io']['pod']['name'], '| expires after', (c['exp'] - c['iat']) // 86400, 'days')
PY
# Save the cluster's CA certificate from kubectl's settings, so curl can check the API server's certificate
kubectl config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > ca.crt
# Define call: GET the URL with curl's extra arguments, then print the HTTP status and the API's message, or the secret it returned
call() { code=$(curl -s --noproxy '*' --cacert ca.crt -o out.json -w '%{http_code}' "$@"); python3 -c "import base64, json, sys; d = json.load(open('out.json')); print('  HTTP', sys.argv[1], d.get('message') or d['metadata']['name'] + ' password=' + base64.b64decode(d['data']['password']).decode())" "$code"; }
# Keep the secret's API address in A
A=https://127.0.0.1:24443/api/v1/namespaces/research/secrets/research-db
# Print a heading, then ask with no token
echo "--- no token"; call "$A"
# Print a heading, then ask with a made-up token
echo "--- a made-up token"; call -H "Authorization: Bearer FAKE-not-a-real-token" "$A"
# Print a heading, then ask with the token from the Pod
echo "--- the token taken from the pod"; call -H "Authorization: Bearer $T" "$A"
)
```
```text
pod/export-shell created
pod/export-shell condition met
token for system:serviceaccount:portal:portal-export | bound to pod export-shell | expires after 365 days
--- no token
  HTTP 403 secrets "research-db" is forbidden: User "system:anonymous" cannot get resource "secrets" in API group "" in the namespace "research"
--- a made-up token
  HTTP 401 Unauthorized
--- the token taken from the pod
  HTTP 200 research-db password=FAKE-research-db-pass-0000
```

These are the worked example's three answers, now from Kubernetes itself. With no token, the request arrived as `system:anonymous` and authorization refused it: 403. The made-up token was rejected by authentication: 401, with no user named at all. The Pod's own token read the secret's value: 200. Note the token's lifetime. The kubelet asked for a short-lived token, but this API server extends mounted tokens to a year (the `--service-account-extend-token-expiration` behavior from the service accounts section), so waiting an hour does not make a stolen token useless.

The fifth block applies the two fixes from the worked example and checks each one.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Find kubectl in ~/.local/bin
export PATH=$HOME/.local/bin:$PATH
# Work in the kind lab folder
cd ~/m24lab/kind
# Define stolen: call the API with the stolen token and print the HTTP status and the API's message
stolen() { code=$(curl -s --noproxy '*' --cacert ca.crt -o out.json -w '%{http_code}' -H "Authorization: Bearer $(cat stolen.token)" https://127.0.0.1:24443/api/v1/namespaces/research/secrets/research-db); python3 -c "import json, sys; print('  HTTP', sys.argv[1], json.load(open('out.json'))['message'])" "$code"; }
# Fix 1: delete the debug binding
kubectl delete clusterrolebinding jdoe-debug
# Fix 2: turn off token automount on the service account
kubectl patch serviceaccount portal-export -n portal -p '{"automountServiceAccountToken": false}'
# Print a heading, then ask can-i again (|| true: "no" exits 1)
echo "--- after the fix"; kubectl auth can-i get secrets/research-db -n research --as=system:serviceaccount:portal:portal-export || true
# Print a heading, then try the stolen token again
echo "--- the stolen token"; stolen
# Print a heading, then delete the Pod: automount is decided when a Pod is created
echo "--- a new Pod"; kubectl delete pod -n portal export-shell
# Create it again from the same file
kubectl apply -f shell-pod.yaml
# Wait until it runs
kubectl wait -n portal --for=condition=Ready pod/export-shell --timeout=180s
# Look for the token folder inside the new Pod (|| true: a missing folder must not stop the block)
kubectl exec -n portal export-shell -- ls /var/run/secrets/kubernetes.io/serviceaccount 2>&1 || true
# Print a heading, then try the stolen token once more: the Pod it was bound to is gone
echo "--- the stolen token, its Pod deleted"; stolen
)
```
```text
clusterrolebinding.rbac.authorization.k8s.io "jdoe-debug" deleted
serviceaccount/portal-export patched
--- after the fix
no
--- the stolen token
  HTTP 403 secrets "research-db" is forbidden: User "system:serviceaccount:portal:portal-export" cannot get resource "secrets" in API group "" in the namespace "research"
--- a new Pod
pod "export-shell" deleted from portal namespace
pod/export-shell created
pod/export-shell condition met
ls: /var/run/secrets/kubernetes.io/serviceaccount: No such file or directory
command terminated with exit code 1
--- the stolen token, its Pod deleted
  HTTP 401 Unauthorized
```

Each fix shows up separately. Deleting `jdoe-debug` turned the stolen token's 200 into 403: the token still proves who the caller is, but RBAC no longer allows the read. Turning off automount changed nothing for the running Pod; it applies when a Pod is created, so the new `export-shell` has no token folder at all (the `ls` error and kubectl's `exit code 1` line are the expected result). Deleting the old Pod also killed its token: the same string now gets 401, because the token was bound to that Pod. As the service accounts section said, deleting the Pod is what expires its token.

When you are done, delete the cluster. This removes its node container; the image and `~/m24lab/kind` stay.

**Linux**

```bash
# Find kind in ~/.local/bin and use Podman, then delete the m24 cluster and its node container
PATH=$HOME/.local/bin:$PATH KIND_EXPERIMENTAL_PROVIDER=podman kind delete cluster --name m24
```
```text
using podman due to KIND_EXPERIMENTAL_PROVIDER
enabling experimental podman provider
Deleting cluster "m24" ...
Deleted nodes: ["m24-control-plane"]
```

Expected:

- The install block prints `kind: OK` and `kubectl: OK`.
- The cluster block prints `kind-m24`, a `Ready` node running `v1.37.0`, and `127.0.0.1:24443->6443/tcp`: the API server is published on this machine only.
- The `can-i` block says `yes` for portal-export reading and listing `research`'s secrets, `yes` for portal's `default` service account too, `no` for deleting, and for Dana `yes` to get `research-db` but `no` to list.
- The attack block prints a token for `system:serviceaccount:portal:portal-export`, bound to `export-shell` and lasting 365 days, then `HTTP 403` for no token, `HTTP 401` for the made-up one and `HTTP 200` with the FAKE password for the stolen one.
- The fix block prints `no`, then `HTTP 403` for the stolen token, a new Pod with no token folder, and finally `HTTP 401` once the old Pod is gone.

Then add one line to your Part 4 finding: what the real cluster confirmed, and one thing it showed that `rbac.py` never could.

If it differs:

- `kind: command not found` or `kubectl: command not found` means the first block did not finish: rerun it.
- A checksum line that says `FAILED` means a download was damaged or changed: delete `~/m24lab/kind/dl` and rerun the first block, and don't install a file that failed.
- `running kind with rootless provider requires cgroup controllers` means systemd is not handing the `cpu` controller to your user: kind's rootless page shows the check and the fix, which needs sudo.
- If the second block stops without printing anything, kind's error is at the end of `~/m24lab/kind/create.log` (`tail -3 ~/m24lab/kind/create.log`).
- `node(s) already exist for a cluster with the name "m24"` means the cluster is still there from an earlier run: run the last block, then the second again.
- `bind: address already in use` for `127.0.0.1:24443` means another program has that port: `ss -ltnp | grep 24443` names it; kind cleans up after this failure, so `kind get clusters` (with `KIND_EXPERIMENTAL_PROVIDER=podman`) prints `No kind clusters found.` If `export-shell` never becomes Ready, the Events list at the end of `kubectl describe pod -n portal export-shell` says why, for example an image that could not be downloaded.
- If the fix block's last line says `HTTP 403` instead of `HTTP 401`, the old Pod was not deleted: `kubectl get pods -n portal` shows it.

## Summary

- Kubernetes keeps the cluster at the desired state you declare in objects; a Deployment creates a ReplicaSet, which creates Pods.
- Every request goes through the API server: authentication (401 if a presented credential is rejected; no credential makes the request `system:anonymous`), authorization (403 on denial), then admission for changes.
- RBAC rules name API groups, resources, verbs and optionally resource names; bindings grant them in one namespace or cluster-wide.
- RBAC has no deny rules: one over-broad binding is enough, and the fix is to remove it.
- A Kubernetes namespace scopes names and policy; it is not a Linux namespace and not network isolation by itself.
- Pods get their service account's token by default; anyone with code execution in the Pod can use it.
- Turn off token automount for Pods that never call the API, and bind roles to named service accounts, not groups.
- On a real cluster, `kubectl auth can-i --as` asks the API server itself; a Pod's mounted token is bound to that Pod and stops working when the Pod is deleted.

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

1. The run printed `yes via RoleBinding research/dana-reader` for `research-db`, `no` for `portal-db` and `no` for listing. **Dana's rule grants only the `get` verb, and `resourceNames` limits it to `research-db`; nothing grants her list.** Even if list were added to that rule, the documentation says a list limited by `resourceNames` is allowed only when the request names that one object with a field selector, so she still could not list everything. She can read the one secret she owns without seeing what else exists.
2. The run printed `RoleBinding portal/jdoe-deployer -> Role deployer: User jdoe` for both questions. **Only Joe, through his deployer Role.** No service account can change the Deployment, which is what you want after the fix.
3. The run printed `yes via RoleBinding research/portal-debug` for listing secrets in `research` and `no` for `portal`, and `risky` flagged `debug-read-all` as used by that binding. **The RoleBinding scoped the ClusterRole to `research`, but `research` is exactly what must stay closed.** "Narrower" did not make it right: every portal service account can still read Dana's secrets. Refuse it.
4. Compare your finding with this one.

    - **Rule:** least privilege; no workload identity may read Secrets outside its own namespace, and no binding should go to a whole service-account group.
    - **Evidence:** the worked example printed `get secrets research research-db yes via ClusterRoleBinding jdoe-debug -> ClusterRole debug-read-all` for portal-export, and `risky` printed `ClusterRole debug-read-all: wildcard, reads all secrets`; your Part 4 run shows which bindings let anyone list `research` secrets before and after the fix.
    - **Risk:** anyone with code execution in any `portal` Pod can read every Secret in every namespace, including `research-db`, and on a real cluster one list call returns all their values.
    - **Fix:** delete `jdoe-debug`; if debugging access is needed, bind a narrow Role to the named user in one namespace with an owner and an expiry; set `automountServiceAccountToken: false` on portal-export; remove its unused Role `export-runner`. Delete the old Pods, and replace the passwords of `research-db` and `portal-db` if anyone may have run code in one.
    - **What the verdict proves:** `rbac.py` reads only the objects in this file and a stated subset of the rules. It ignores default and aggregated ClusterRoles, other authorizers and any binding not in the file, so its `no` does not prove `no` on a real cluster; there, someone with access would check every binding on the live cluster.
5. The run printed `yes` for portal-export and for portal's `default` service account listing `research`'s secrets, a 365-day token bound to `export-shell`, `HTTP 403`, `HTTP 401` and `HTTP 200` for the three calls, and after the fixes `no`, `HTTP 403`, no token folder in the new Pod and `HTTP 401` for the stolen token. **The real cluster confirmed the finding: `jdoe-debug` lets any portal service account read every secret in `research`, and a token taken from a Pod reads them over the API.** It also showed what `rbac.py` could not: a service account nobody granted anything (`default`) gets the same access through the group, the stolen token was valid for a year, not an hour, and deleting the Pod is what finally killed it. Deleting the binding stopped this read at once. Turning off the mount protects only new Pods, so the stolen token kept working until its Pod was deleted. The review asks for all three.

## Sources and further reading

Sources checked as of November 19, 2026 (Module 24 review; first checked November 7, 2026); the anonymous-request and default-role facts on November 8, 2026; the Shadowserver figures, anonymous endpoint configuration, `resourceNames` with list, RBAC good practices and service account token lifetimes on November 13, 2026; kind, its rootless and configuration pages, the `kubectl` install page and `kubectl auth can-i` on December 13, 2026, when Try it Part 5 was run on the course's test PC. The manifests, tokens, users and secrets are made-up teaching data, and the evaluator and API server are teaching models, not Kubernetes.

- The Shadowserver Foundation, [Over 380 000 open Kubernetes API servers](https://www.shadowserver.org/news/over-380-000-open-kubernetes-api-servers/) (May 17, 2022): the `/version` scan method on ports 6443 and 443, 381,645 of 454,729 instances answering 200 OK on May 16, 2022, the non-intrusive caveat and the recommendations.
- Kubernetes documentation, [Controlling Access to the Kubernetes API](https://kubernetes.io/docs/concepts/security/controlling-access/): authentication, authorization and admission stages, 401 and 403, and the default port.
- Kubernetes documentation, [Authenticating](https://kubernetes.io/docs/reference/access-authn-authz/authentication/): anonymous requests become `system:anonymous` in the group `system:unauthenticated`, an invalid bearer token gets 401, anonymous access is on by default, `--anonymous-auth=false` turns it off, and (stable since 1.34, first available in 1.31) an `AuthenticationConfiguration` can limit anonymous access to `/livez`, `/readyz` and `/healthz`; Users are not API objects.
- Kubernetes documentation, [Using RBAC Authorization](https://kubernetes.io/docs/reference/access-authn-authz/rbac/) (last modified August 26, 2026): Roles, ClusterRoles and bindings, rule fields, purely additive permissions, service account subjects, the `escalate` and `bind` verbs, the wildcard warning, `resourceNames` with list and watch, `""` as the core API group, and the default `system:public-info-viewer` role bound to `system:authenticated` and `system:unauthenticated`.
- Kubernetes documentation, [Role Based Access Control Good Practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/): list and watch on Secrets reveal their contents, and the risks of the `impersonate`, `escalate` and `bind` verbs and of wildcards.
- Kubernetes documentation, [Secrets](https://kubernetes.io/docs/concepts/configuration/secret/) (read January 1, 2027): a Pod can use a Secret as files in a mounted volume, and the kubelet keeps the copy for the Pod on the node.
- Kubernetes documentation, [Deployments](https://kubernetes.io/docs/concepts/workloads/controllers/deployment/): the Deployment, ReplicaSet and Pod chain and the selector rule.
- Kubernetes documentation, [Namespaces](https://kubernetes.io/docs/concepts/overview/working-with-objects/namespaces/): unique names per namespace, the initial namespaces and objects that are not namespaced.
- Kubernetes documentation, [Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/): Pods are non-isolated, accepting and sending all traffic, until a policy selects them.
- Kubernetes documentation, [Service Accounts](https://kubernetes.io/docs/concepts/security/service-accounts/): service accounts as namespaced non-human identities, the default service account and its permissions, and opting out of automatic credentials.
- Kubernetes documentation, [Configure Service Accounts for Pods](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/): the token path, `automountServiceAccountToken` on the ServiceAccount and the Pod (Pod wins) and bounded token lifetimes.
- Kubernetes documentation, [Managing Service Accounts](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/): TokenRequest tokens expire when the Pod is deleted or after 1 hour by default, the kubelet refreshes them, the extended expiration of up to a year, and the cleanup of legacy Secret-based tokens (from 1.29, stable since 1.30).
- kind, [Quick Start](https://kind.sigs.k8s.io/docs/user/quick-start/): release binaries from `kind.sigs.k8s.io/dl`, `KIND_EXPERIMENTAL_PROVIDER=podman`, the `kind-<name>` context, `~/.kube/config` and `kind delete cluster`; [Rootless](https://kind.sigs.k8s.io/docs/user/rootless/): Podman 3.0 or later, cgroup v2 and delegation of the `cpu` controller (default from systemd 252); [Configuration](https://kind.sigs.k8s.io/docs/user/configuration/): `apiServerAddress` and `apiServerPort`, and the advice to expose kind only on loopback. kind v0.33.0's default node image is `kindest/node:v1.37.0`.
- Kubernetes documentation, [Install and Set Up kubectl on Linux](https://kubernetes.io/docs/tasks/tools/install-kubectl-linux/): the download and checksum commands, installing to `~/.local/bin` without root, and keeping `kubectl` within one minor version of the cluster.
- Kubernetes documentation, [kubectl auth can-i](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_auth/kubectl_auth_can-i/): `VERB TYPE/NAME`, and checking for another user or service account with `--as`, which needs impersonation rights.

---

Previous: [Hardening containers](24-02_container-hardening.md) (Lesson 24.2)

[Module 24 overview](00_Module_overview.md)

Next: [Kubernetes policy and operations](24-04_kubernetes-security.md) (Lesson 24.4)
