# Tarnbeck Orchestra: the March access list

## The situation

Ingrid is the general manager of Tarnbeck Orchestra. Its system, Score, holds the contracts, bank details and concert fees of 74 players and staff. You help the orchestra with security. She writes to you on Tuesday 9 March 2027:

"Henrik signs the access list every quarter and it always comes back clean. A trustee asked me how we know that. Could you look with fresh eyes, and tell me what to do and what I can say to the trustees on Thursday?"

## The evidence

Active accounts in Score on 9 March 2027 at 08:00 UTC; closed ones are left out. `active_since` is the day the account was last switched on. Times are UTC.

```text
account      staff_no  roles                 active_since  last_sign_in      owner
ingrid.a     1001      VIEW                  2017-03-01    2027-03-05 10:31  -
henrik.b     1004      PAY_RELEASE           2018-09-03    2027-03-08 14:20  -
sabine.r     1006      CONTRACT_EDIT         2019-01-07    2027-03-08 09:02  -
nadia.t      1011      ADMIN                 2026-09-01    2027-03-09 07:48  -
priya.n      1015      CONTRACT_EDIT         2020-10-05    2026-12-18 15:40  -
greta.m      1019      PAY_EDIT,PAY_RELEASE  2022-05-02    2027-03-08 13:55  -
tobias.w     1022      PAY_EDIT              2021-04-06    2026-10-30 09:12  -
marta.k      1027      VIEW                  2019-08-19    2027-03-08 11:17  -
oskar.j      1031      CONTRACT_EDIT         2023-02-01    2027-03-04 16:05  -
lena.d       1036      VIEW                  2027-02-15    2027-03-08 08:44  -
wanda.p      1044      PAY_EDIT              2027-02-01    2027-03-08 10:26  -
svc-payfile  -         PAY_FILE              2022-11-14    2027-02-25 02:00  ivo (1017)
svc-backup   -         BACKUP                2026-09-08    2027-03-09 01:30  nadia (1011)
```

The staff list from personnel, same morning, one line per job or contract. Players have no account and are left out.

```text
staff_no  name       job                  from        to
1001      Ingrid A.  general manager      2017-03-01  -
1004      Henrik B.  finance manager      2018-09-03  -
1006      Sabine R.  personnel manager    2019-01-07  -
1011      Nadia T.   systems officer      2026-09-01  -
1015      Priya N.   personnel assistant  2020-10-05  -           (on leave 2027-01-04 to 2027-07-02)
1017      Ivo L.     systems officer      2020-02-03  2026-08-28
1019      Greta M.   payroll assistant    2022-05-02  2027-01-31
1019      Greta M.   finance officer      2027-02-01  -
1022      Tobias W.  payroll assistant    2021-04-06  2026-10-30
1027      Marta S.   librarian            2019-08-19  -
1031      Oskar J.   stage manager        2023-02-01  -
1036      Lena D.    concert planner      2024-01-08  2027-01-29
1036      Lena D.    concert planner      2027-02-15  -
1044      Wanda P.   payroll assistant    2027-02-01  -
```

The rule page for Score, with its exceptions.

```text
1 VIEW: all staff. CONTRACT_EDIT: personnel. PAY_EDIT (change bank details and fees): payroll assistant.
  PAY_RELEASE (send payments): finance manager, finance officer. ADMIN: systems officer.
  PAY_FILE and BACKUP: service accounts only.
2 Nobody holds PAY_EDIT and PAY_RELEASE together. ADMIN holds neither.
3 Roles follow the current job. Accounts of leavers are closed within 5 working days of the last day.
4 A service account (used by a program) has a named owner who works here.
5 An exception needs a reason, an end date and the signature of the role's owner.
6 The finance manager reviews all accounts every quarter and signs.
Exception E-03: oskar.j, CONTRACT_EDIT, covers personnel work, 2027-01-11 to 2027-06-30, signed Sabine
```

The record of the last review. Times are UTC.

```text
Review Q4 2026   reviewer henrik.b   opened 2026-12-04 15:52   signed 2026-12-04 15:55
keep (12): ingrid.a henrik.b sabine.r nadia.t priya.n greta.m tobias.w marta.k oskar.j lena.d
           svc-payfile svc-backup
change (0): -    remove (0): -    comments: -
```

## Notes from Tarnbeck Orchestra

- Role owners: Henrik for the PAY roles, Sabine for CONTRACT_EDIT, Nadia for ADMIN and BACKUP.
- A staff number belongs to one person for life. Account names never change.
- Nadia closes accounts and changes roles. Sabine emails her about leavers and job changes.
- A role change or a closed account counts from the next sign-in. An open session goes on until Nadia ends it.
- Wages and fees are paid on the 25th of each month. At 02:00 UTC that day a job signs in as `svc-payfile` and builds the payment file. Ivo set it up. The password is in the job's settings.
- Score keeps a change log for 12 months: who changed which bank details, and who released which payment. Nadia can export it, but nobody has asked yet.
- The first review of 2027 is due by 31 March.

## Your task

Tell Ingrid what state the access to Score is in and what she can honestly tell the trustees. Say what should change today, what has to wait for somebody's word, and whose. Then say how the March review should be done.
