# Quayside Childcare: four sentences for the funder

## The situation

Quayside Childcare runs three nurseries. A funder visits on Thursday, 3 December 2026. Ruth, the manager, wants to give them a signed page about the computers. You help Ruth. Today is Monday, 30 November 2026.

Ruth writes: "Ines and Tom look after our PCs and gave me these exports. I want to sign today. Can I?"

Her draft says:

1. Every PC in use got the November Windows security update within 14 days of its release.
2. Drive C: is encrypted on every PC in use.
3. Every PC in use keeps its Windows Security log for at least 90 days.
4. Only the accounts of Ines and Tom can change our settings script in the shared repository.

## The evidence

All dates are UTC, written year-month-day.

PC export, made by Ines on 2026-11-30. `last_seen`: when the PC last sent data. `installed`: install date of its newest Windows update. The last three columns describe the Security log.

```text
pc,last_seen,build,installed,max_bytes,log_mode,oldest_event
QC-01,2026-11-30,26200.9974,2026-11-12,20971520,Circular,2026-11-09
QC-02,2026-11-30,26200.9974,2026-11-16,20971520,Circular,2026-08-14
QC-03,2026-11-30,26200.9974,2026-11-11,20971520,Circular,2026-11-17
QC-04,2026-11-30,26200.9974,2026-11-20,20971520,Circular,2026-10-02
QC-05,2026-11-30,26200.9974,2026-11-23,20971520,Circular,2026-07-30
QC-06,2026-11-04,26200.9711,2026-10-15,20971520,Circular,2026-07-19
QC-07,2026-11-30,26200.9974,2026-11-13,20971520,Circular,2026-10-20
QC-08,2026-11-30,26200.9974,2026-11-12,20971520,Circular,2026-11-02
QC-09,2026-11-30,26200.9974,2026-11-12,20971520,Circular,2026-11-02
```

Encryption export, made by Tom on 2026-10-12.

```text
pc,mount_point,volume_status,protection_status
QC-01,C:,FullyEncrypted,On
QC-02,C:,FullyEncrypted,On
QC-03,C:,FullyEncrypted,On
QC-04,C:,FullyEncrypted,On
QC-05,C:,FullyEncrypted,On
QC-06,C:,FullyEncrypted,On
QC-07,C:,FullyEncrypted,On
```

Settings script, read on 2026-11-30: the full Git history, then two lists from the website that hosts the repository.

```text
14bbdff 2026-10-05 Front Desk <desk@quayside.example> Turn off Remote Desktop
781a97a 2026-06-22 Ines <ines@quayside.example> Turn off Guest account
1aebe2f 2026-02-09 Tom <tom@quayside.example> Security log 20 MB, overwrite oldest: enough for 90 days

ACCESS  account=ines write   account=tom write   account=ruth read
PUSH    14bbdff  2026-10-05  account=tom
PUSH    781a97a  2026-06-22  account=ines
PUSH    1aebe2f  2026-02-09  account=tom
```

## Notes from Quayside Childcare

- We own nine PCs. "In use" means that staff can work on it today. QC-08 and QC-09 came into use on 2 November 2026, the others in spring 2025.
- A repair shop has had QC-06 since 5 November (broken screen).
- All run Windows 11 version 25H2. Microsoft released the November security update, build 26200.9974, on 10 November 2026. Build 26200.9711 is October's.
- Ines found no event 1102, "The audit log was cleared", in any Security log.
- The logs are copied nowhere else.
- ACCESS names every account that can open the repository. Only a write account can push. The website takes the account from the sign-in, not from the commit.
- Ines and Tom make the technical changes. Ruth decides what the funder is told.

## Your task

Tell Ruth which sentences she can sign today. Rewrite the others so that they are true today. Then say what should be done first, and who decides.
