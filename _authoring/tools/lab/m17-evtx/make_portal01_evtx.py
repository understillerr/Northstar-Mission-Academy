#!/usr/bin/env python3
"""Generates the made-up portal01 event logs for Lesson 17.4 Try it Part 7.

Writes Security.evtx and System.evtx: portal01's Security and System events for
2026-11-03 11:30 to 12:15 UTC. The incident events are the ones the lesson's events.csv
summarizes, with the fields a real export carries; the rest is routine activity.
Event layouts follow Microsoft's documented XML for 4688 and 4698 and a real 7045 record.
Usage: make_portal01_evtx.py OUTDIR
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from evtxwriter import write_evtx, T_STR, T_SID, T_HEX64, T_U32, T_GUID, T_BIN

COMPUTER = 'portal01'
SEC = dict(provider='Microsoft-Windows-Security-Auditing',
           guid='{54849625-5478-4994-A5BA-3E3B0328C30D}', keywords=0x8020000000000000,
           pid=4, channel='Security', computer=COMPUTER)
SCM = dict(provider='Service Control Manager', guid='{555908d1-a6d7-4695-8e1e-26931d2012f4}',
           source_name='Service Control Manager', qualifiers=16384, level=4,
           keywords=0x8080000000000000, pid=688, channel='System', computer=COMPUTER)
SYSTEM_SID, LOCAL = 'S-1-5-18', 'PORTAL01'
SVC_BACKUP2 = 'S-1-5-21-1000000101-2000000202-3000000303-1004'   # local account (made up)
SVC_PORTAL_DB = 'S-1-5-21-1000000101-2000000202-3000000303-1002'
PS = r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
SVCHOST = r'C:\Windows\System32\svchost.exe'
TASK_XML = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'PortalSync.xml'),
                encoding='utf-8').read().replace('encoding="UTF-8"', 'encoding="UTF-16"')
TASK_XML = '\n'.join(l for l in TASK_XML.splitlines() if not l.lstrip().startswith('<!--'))


def proc(time, tid, subj_sid, subj_name, subj_dom, logon, new_pid, image, parent_pid, parent,
         cmdline, elevation='%%1936', label='S-1-16-16384'):
    return {'system': dict(SEC, event_id=4688, version=2, task=13312, time=time, tid=tid),
            'data': [('SubjectUserSid', T_SID, subj_sid), ('SubjectUserName', T_STR, subj_name),
                     ('SubjectDomainName', T_STR, subj_dom), ('SubjectLogonId', T_HEX64, logon),
                     ('NewProcessId', T_HEX64, new_pid), ('NewProcessName', T_STR, image),
                     ('TokenElevationType', T_STR, elevation), ('ProcessId', T_HEX64, parent_pid),
                     ('CommandLine', T_STR, cmdline), ('TargetUserSid', T_SID, 'S-1-0-0'),
                     ('TargetUserName', T_STR, '-'), ('TargetDomainName', T_STR, '-'),
                     ('TargetLogonId', T_HEX64, 0), ('ParentProcessName', T_STR, parent),
                     ('MandatoryLabel', T_SID, label)]}


def logon(time, tid, logon_type, user, dom, sid, logon_id, process):
    return {'system': dict(SEC, event_id=4624, version=2, task=12544, time=time, tid=tid),
            'data': [('SubjectUserSid', T_SID, SYSTEM_SID), ('SubjectUserName', T_STR, 'PORTAL01$'),
                     ('SubjectDomainName', T_STR, 'NORTHSTAR'), ('SubjectLogonId', T_HEX64, 0x3e7),
                     ('TargetUserSid', T_SID, sid), ('TargetUserName', T_STR, user),
                     ('TargetDomainName', T_STR, dom), ('TargetLogonId', T_HEX64, logon_id),
                     ('LogonType', T_U32, logon_type), ('LogonProcessName', T_STR, 'Advapi  '),
                     ('AuthenticationPackageName', T_STR, 'Negotiate'),
                     ('WorkstationName', T_STR, '-'), ('LogonGuid', T_GUID, '{00000000-0000-0000-0000-000000000000}'),
                     ('TransmittedServices', T_STR, '-'), ('LmPackageName', T_STR, '-'),
                     ('KeyLength', T_U32, 0), ('ProcessId', T_HEX64, 0x2b0),
                     ('ProcessName', T_STR, process), ('IpAddress', T_STR, '-'),
                     ('IpPort', T_STR, '-'), ('ImpersonationLevel', T_STR, '%%1833'),
                     ('RestrictedAdminMode', T_STR, '-'), ('TargetOutboundUserName', T_STR, '-'),
                     ('TargetOutboundDomainName', T_STR, '-'), ('VirtualAccount', T_STR, '%%1843'),
                     ('TargetLinkedLogonId', T_HEX64, 0), ('ElevatedToken', T_STR, '%%1842')]}


def security_events():
    ev = [
        # routine: the portal's database worker account starts its job (svc-portal-db is in the baseline)
        logon('2026-11-03T11:31:04.2181133Z', 1840, 5, 'svc-portal-db', LOCAL, SVC_PORTAL_DB,
              0x5a1e2, r'C:\Windows\System32\services.exe'),
        proc('2026-11-03T11:31:04.3920417Z', 1840, SVC_PORTAL_DB, 'svc-portal-db', LOCAL, 0x5a1e2,
             0x1a2c, r'C:\Program Files\PortalWorker\PortalWorker.exe', 0x2b0,
             r'C:\Windows\System32\services.exe', r'"C:\Program Files\PortalWorker\PortalWorker.exe" --queue nightly-thumbs',
             label='S-1-16-12288'),
        # incident: schtasks imports the prepared task file
        proc('2026-11-03T11:38:52.6603318Z', 2212, SVC_BACKUP2, 'svc-backup2', LOCAL, 0x7c3a91,
             0x1d48, r'C:\Windows\System32\schtasks.exe', 0x1b90, r'C:\Windows\System32\cmd.exe',
             r'schtasks.exe /create /tn PortalSync /xml C:\ProgramData\PortalSync\task.xml',
             elevation='%%1937', label='S-1-16-12288'),
        {'system': dict(SEC, event_id=4698, version=0, task=12804, time='2026-11-03T11:38:53.0128842Z', tid=2212),
         'data': [('SubjectUserSid', T_SID, SVC_BACKUP2), ('SubjectUserName', T_STR, 'svc-backup2'),
                  ('SubjectDomainName', T_STR, LOCAL), ('SubjectLogonId', T_HEX64, 0x7c3a91),
                  ('TaskName', T_STR, r'\PortalSync'), ('TaskContent', T_STR, TASK_XML)]},
        # incident: the task's first and second runs
        proc('2026-11-03T11:40:00.4471205Z', 3016, SYSTEM_SID, 'PORTAL01$', 'NORTHSTAR', 0x3e7, 0x1f04, PS,
             0x4d0, SVCHOST, r'powershell.exe -NoProfile -WindowStyle Hidden -File C:\ProgramData\PortalSync\sync.ps1'),
        # routine: IIS starts a worker process for the portal's application pool
        proc('2026-11-03T11:52:31.8837206Z', 3016, SYSTEM_SID, 'PORTAL01$', 'NORTHSTAR', 0x3e7, 0x0c30,
             r'C:\Windows\System32\inetsrv\w3wp.exe', 0x6f8, SVCHOST,
             r'c:\windows\system32\inetsrv\w3wp.exe -ap "PortalAppPool" -v "v4.0" -l "webengine4.dll" -a \\.\pipe\iisipm6d1d -h "C:\inetpub\temp\apppools\PortalAppPool\PortalAppPool.config" -w "" -m 0 -t 20 -ta 0',
             label='S-1-16-12288'),
        proc('2026-11-03T12:10:00.5106913Z', 3016, SYSTEM_SID, 'PORTAL01$', 'NORTHSTAR', 0x3e7, 0x2290, PS,
             0x4d0, SVCHOST, r'powershell.exe -NoProfile -WindowStyle Hidden -File C:\ProgramData\PortalSync\sync.ps1'),
    ]
    for i, e in enumerate(ev, start=1):
        e['system']['record_id'] = 48210 + i
    return ev


def system_events():
    ev = [
        # routine: Windows Update service starts and stops
        {'system': dict(SCM, event_id=7036, time='2026-11-03T11:33:12.9022156Z', tid=1104),
         'data': [('param1', T_STR, 'Windows Update'), ('param2', T_STR, 'running'),
                  ('Binary', T_BIN, '770075006100750073006500720076002F0034000000')]},
        # incident: the service install
        {'system': dict(SCM, event_id=7045, time='2026-11-03T11:40:03.1836620Z', tid=2240, user_sid=SVC_BACKUP2),
         'data': [('ServiceName', T_STR, 'PortalUpdater'),
                  ('ImagePath', T_STR, r'C:\ProgramData\PortalSync\updater.exe'),
                  ('ServiceType', T_STR, 'user mode service'), ('StartType', T_STR, 'auto start'),
                  ('AccountName', T_STR, 'LocalSystem')]},
        {'system': dict(SCM, event_id=7036, time='2026-11-03T11:49:57.4410838Z', tid=1104),
         'data': [('param1', T_STR, 'Windows Update'), ('param2', T_STR, 'stopped'),
                  ('Binary', T_BIN, '770075006100750073006500720076002F0031000000')]},
    ]
    for i, e in enumerate(ev, start=1):
        e['system']['record_id'] = 9310 + i
    return ev


if __name__ == '__main__':
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    write_evtx(os.path.join(out, 'Security.evtx'), security_events())
    write_evtx(os.path.join(out, 'System.evtx'), system_events())
