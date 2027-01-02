# Tansy Garden Supplies: Wednesday morning in the ordering app

## The situation

Tansy Garden Supplies is a dealer in Limassol, Cyprus. You look after its computers. Eleni, the owner, calls on Wednesday 14 April 2027 at 08:10:

"A trade order Katerina entered this morning got 60 percent discount. Orders for today are missing. The log is full of stocksync errors. Is stocksync doing this? I want to restore a backup before we open at 09:00."

## The evidence

**1. The app's help page on its log**

```text
number  date  time  event  account  from-address  details
signin.ok / signin.refused   why=password | no-such-account | expired
s=     session number, given at sign-in. Later lines carry it. The app skips numbers.
n=     machine accounts only: attempts since their previous line. They get
       one line every three hours, and one when the result changes.
key    lets a program use the app as that account, without its password
rule=  the price rule an order used; rule 3 is the trade discount
Every sign-in, export and change is logged. Reading and signing out are not.
```

**2. The log, complete from Tuesday 14:00 to Wednesday 08:05, Limassol time**

```text
20441 13/04/27 14:10:07 signin.ok       stocksync 192.0.2.30    n=36
20442 13/04/27 14:15:07 signin.refused  stocksync 192.0.2.30    why=expired n=1
20443 13/04/27 14:31:52 order.new       stelios   192.0.2.30    s=4452 order=5122 rule=1
20444 13/04/27 15:02:18 signin.refused  katerina  192.0.2.30    why=password
20445 13/04/27 15:02:41 signin.ok       katerina  192.0.2.30    s=4458
20446 13/04/27 15:09:30 order.new       katerina  192.0.2.30    s=4458 order=5123 rule=3
20447 13/04/27 17:15:07 signin.refused  stocksync 192.0.2.30    why=expired n=36
20448 13/04/27 20:15:07 signin.refused  stocksync 192.0.2.30    why=expired n=36
20449 13/04/27 22:31:12 signin.ok       nikos     198.51.100.62 s=4467
20450 13/04/27 22:38:45 order.new       nikos     198.51.100.62 s=4467 order=5124 rule=3
20451 13/04/27 22:56:03 signin.refused  admin     203.0.113.184 why=no-such-account
20452 13/04/27 23:08:20 order.new       nikos     198.51.100.62 s=4467 order=5125 rule=3
20453 13/04/27 23:15:07 signin.refused  stocksync 192.0.2.30    why=expired n=36
20454 13/04/27 23:24:37 signin.refused  eleni     203.0.113.184 why=password
20455 13/04/27 23:51:10 signin.refused  katerina  203.0.113.184 why=password
20456 14/04/27 00:19:44 signin.refused  marios    203.0.113.184 why=no-such-account
20457 14/04/27 00:46:29 signin.refused  petros    203.0.113.184 why=password
20458 14/04/27 01:13:05 signin.ok       stelios   203.0.113.184 s=4471
20459 14/04/27 01:21:33 customer.export stelios   203.0.113.184 s=4471 rows=2184
20460 14/04/27 01:29:16 key.new         stelios   203.0.113.184 s=4471 key=K19
20461 14/04/27 02:15:07 signin.refused  stocksync 192.0.2.30    why=expired n=36
20462 14/04/27 02:34:08 rule.change     stelios   203.0.113.184 s=4471 rule=3 discount=12->60
20463 14/04/27 02:36:51 rule.delete     stelios   203.0.113.184 s=4471 rule=8
20464 14/04/27 02:41:14 order.delete    stelios   203.0.113.184 s=4471 order=5120
20465 14/04/27 02:43:02 order.delete    stelios   203.0.113.184 s=4471 order=5123
20466 14/04/27 02:46:39 order.delete    stelios   203.0.113.184 s=4471 order=5125
20467 14/04/27 05:15:07 signin.refused  stocksync 192.0.2.30    why=expired n=36
20468 14/04/27 07:22:10 signin.ok       katerina  192.0.2.30    s=4480
20469 14/04/27 07:26:48 order.new       katerina  192.0.2.30    s=4480 order=5126 rule=3
```

**3. The hosting company's backup list, times in UTC**

```text
copy  taken (UTC)       kept at         check                          remarks
C1    2027-04-13 04:50  second site     checksum ok, test restore ok   daily copy, kept 30 days
C2    2027-04-13 16:50  hosting centre  checksum ok, not opened
C3    2027-04-13 19:50  second site     checksum ok, test restore ok
C4    2027-04-13 22:50  hosting centre  checksum ok, test restore ok
C5    2027-04-14 01:50  hosting centre  none                           stopped at 61 percent
C6    2027-04-14 04:50  second site     checksum ok, test restore ok   newest
```

## Notes from Tansy Garden Supplies

- Cyprus clocks are at UTC+03:00 since 28 March 2027. They were also on 15 October 2026.
- The app runs at a hosting company. Our router gives every office computer the same outside address, 192.0.2.30.
- stocksync is a program on the stockroom PC. It sends stock counts every five minutes. Its password was last set on 15 October 2026 at 14:12.
- Passwords expire after exactly 180 days. Signing in takes only a name and a password.
- Stelios works from 09:00 to 17:00, only in the office. He says he did not use the app last night.
- Nikos is at a fair in Thessaloniki until Thursday. His phone is off.
- Marios left in January; his account was removed.
- The app holds 2,184 customers: names, addresses, phone numbers and purchases. No card numbers.
- A session ends 12 hours after sign-in, or when Kyriakos at the hosting company ends it. He can also disable accounts and keys; neither ends an open session, and a disabled account's key still works.
- A copy holds the whole app: orders, customers, price rules, accounts with their passwords, keys and the log, but no open sessions. Kyriakos can restore it over the live app or into an empty one. Staff accounts cannot reach the copies.

## Your task

Tell Eleni what happened and whether stocksync did it. Say which copy you would use and how, why not the others, what is lost, and what must be entered again by hand. What comes before and after, and who decides?
