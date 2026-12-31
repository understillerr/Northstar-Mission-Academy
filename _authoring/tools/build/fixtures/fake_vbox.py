#!/usr/bin/env python3
"""A stand-in for VBoxManage, for range_check.py only: one made-up VM kept in $NS_FAKE/vm.json (its disk is a string, its
snapshots a chain). $NS_FAKE/fail names one step that fails: take, restore, delete, list, baseline, or kill (its caller, before a restore)."""
import base64
import json
import os
import sys

S = os.environ['NS_FAKE']
a = sys.argv[1:]
P = os.path.join(S, 'vm.json')
with open(P) as f:
    vm = json.load(f)


def save():
    with open(P, 'w') as f:
        json.dump(vm, f)


def fails(step):
    try:
        with open(os.path.join(S, 'fail')) as f:
            return f.read().strip() == step
    except OSError:
        return False


def stop(why):
    sys.stderr.write('VBoxManage: error: %s\n' % why)
    sys.exit(1)


if a[:2] == ['list', 'runningvms']:
    if vm['state'] == 'running':
        print('"%s" {0}' % vm['name'])
    sys.exit()
name = a[1]
if name != vm['name']:
    stop('no such machine')
with open(os.path.join(S, 'vbox.log'), 'a') as f:
    f.write(' '.join(x[:40] for x in a[:4]) + '\n')
if a[0] == 'showvminfo':
    print('name="%s"\nVMState="%s"' % (name, vm['state']))
elif a[0] == 'startvm':
    vm['state'] = 'running'
elif a[0] == 'controlvm':
    vm['state'] = 'poweroff'
elif a[0] == 'guestcontrol':
    if vm['state'] != 'running':
        stop('not running')
    text = base64.b64decode(a[-1]).decode('utf-16-le')
    if 'BASELINE START' in text:
        vm['disk'] += '+baseline'
        save()
        sys.exit(1 if fails('baseline') else 0)
    if 'FIXTURE INJECT' in text:
        vm['disk'] += '+fault'
        print('NSJSON-BEGIN\n{"seed": 1, "fault": {"ticket_text": "Fixture ticket"}}\nNSJSON-END')
    elif 'NSJSON-END' in text:
        print('NSJSON-BEGIN\n{}\nNSJSON-END')
    else:
        print('ad.lab.test')
elif a[0] == 'snapshot':
    snaps = vm['snaps']
    if a[2] == 'list':
        if fails('list'):
            stop('no list')
        for i, s in enumerate(snaps):
            print('SnapshotName%s="%s"' % ('-1' * i, s[0]))
        print('CurrentSnapshotName="%s"' % vm['current'])
    elif a[2] == 'take':
        if fails('take'):
            stop('disk full')
        snaps.append([a[3], vm['disk']])
        vm['current'] = a[3]
    else:
        hit = [s for s in snaps if s[0] == a[3]]
        if not hit or fails(a[2]):
            stop('could not ' + a[2])
        if a[2] == 'restore':
            if fails('kill'):   # the window is closed just before the restore
                os.kill(os.getppid(), 9)
                sys.exit(1)
            if vm['state'] == 'running':
                stop('running')
            vm['disk'], vm['current'] = hit[0][1], a[3]
        elif a[2] == 'delete':
            i = snaps.index(hit[0])
            snaps.pop(i)
            if vm['current'] == a[3]:
                vm['current'] = snaps[i - 1][0]
save()
