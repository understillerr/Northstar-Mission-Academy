# Ottery Loom: Tuesday evening at the label printer

## The situation

You help a small weaving mill in Devon, England, with its computers. Ines, the manager, calls on Tuesday 9 February 2027 at 19:06:

"The label printer works only now and then. The monitoring box has shown a red light for it three times. Bram blames computer .23, which is full of failed lookups. Or is it the printer's new parts? Can I switch the printer off and go home?"

## The evidence

Times are UTC, the same as the mill's clocks.

**1. The device list, checked by Ines on 5 February**

```text
address               MAC                   device
192.168.24.1          00:00:5e:00:53:01     router, answers name lookups (DNS)
192.168.24.2          00:00:5e:00:53:02     switch
192.168.24.5          00:00:5e:00:53:05     monitoring box
192.168.24.10         00:00:5e:00:53:10     heddle, pattern server
192.168.24.11         00:00:5e:00:53:11     bobbin, file server
192.168.24.21 to .24  00:00:5e:00:53:21-24  office computers
192.168.24.31, .32    00:00:5e:00:53:31,32  loom controllers
192.168.24.40         00:00:5e:00:53:40     label printer
```

**2. Lines picked from the monitoring box's capture: time, sender's MAC, packet**

```text
18:52:18.681 00:00:5e:00:53:23  192.168.24.23.45895 > 192.168.24.1.53: 52619+ A? woolshed.ottery.example.
18:52:18.682 00:00:5e:00:53:01  192.168.24.1.53 > 192.168.24.23.45895: 52619 NXDomain 0/0/0
18:56:01.686 00:00:5e:00:53:05  Request who-has 192.168.24.40 tell 192.168.24.5
18:56:01.689 00:00:5e:00:53:40  Reply 192.168.24.40 is-at 00:00:5e:00:53:40
18:56:01.689 00:00:5e:00:53:05  192.168.24.5.50352 > 192.168.24.40.9100: Flags [S], length 0
18:56:01.689 00:00:5e:00:53:40  192.168.24.40.9100 > 192.168.24.5.50352: Flags [S.], length 0
18:56:53.712 5e:31:c4:0a:7b:92  Request who-has 192.168.24.1 tell 192.168.24.40
18:56:53.712 5e:31:c4:0a:7b:92  192.168.24.40.57846 > 192.168.24.1.22: Flags [S], length 0
18:56:53.712 00:00:5e:00:53:01  192.168.24.1.22 > 192.168.24.40.57846: Flags [R.], length 0
18:56:53.713 5e:31:c4:0a:7b:92  Request who-has 192.168.24.3 tell 192.168.24.40
18:57:17.751 5e:31:c4:0a:7b:92  192.168.24.40.44514 > 192.168.24.21.22: Flags [S], length 0
18:58:01.687 00:00:5e:00:53:05  Request who-has 192.168.24.40 tell 192.168.24.5
18:58:01.688 5e:31:c4:0a:7b:92  Reply 192.168.24.40 is-at 5e:31:c4:0a:7b:92
18:58:01.688 00:00:5e:00:53:05  192.168.24.5.47558 > 192.168.24.40.9100: Flags [S], length 0
18:58:01.688 5e:31:c4:0a:7b:92  192.168.24.40.9100 > 192.168.24.5.47558: Flags [R.], length 0
18:58:01.689 00:00:5e:00:53:40  Reply 192.168.24.40 is-at 00:00:5e:00:53:40
18:59:32.055 5e:31:c4:0a:7b:92  192.168.24.40.53378 > 192.168.24.10.22: Flags [S], length 0
18:59:32.055 00:00:5e:00:53:10  192.168.24.10.22 > 192.168.24.40.53378: Flags [S.], length 0
19:01:01.688 00:00:5e:00:53:40  Reply 192.168.24.40 is-at 00:00:5e:00:53:40
19:01:01.688 00:00:5e:00:53:40  192.168.24.40.9100 > 192.168.24.5.38062: Flags [S.], length 0
19:01:01.688 5e:31:c4:0a:7b:92  Reply 192.168.24.40 is-at 5e:31:c4:0a:7b:92
```

**3. All connections and lookups in the capture, 18:52:00 to 19:03:01, counted**

`from .40*` means: sent from .40 with MAC 5e:31:c4:0a:7b:92. Bytes are data only.

```text
from  to                        port     first     last      tries  result
.5    .10                       22       18:52:01  19:03:01  12     12 accepted
.5    .11                       445      18:52:01  19:03:01  12     12 accepted
.5    .40                       9100     18:52:01  19:03:01  12     9 accepted, 3 refused (18:58:01, 19:00:01, 19:03:01)
.23   .1                        53       18:52:18  19:02:48  22     22 NXDomain, all for woolshed
.40*  .1 .2 .5 .11 .31 .32      22,3389  18:56:53  18:57:33  12     12 refused
.40*  .21 .22 .23 .24           22,3389  18:57:17  18:57:23  8      8 no answer
.40*  .10                       3389     18:57:03  18:57:03  1      1 refused
.40*  .10                       22       18:57:03  18:57:03  1      accepted, 0 bytes sent, 43 received
.40*  .10                       22       18:59:32  18:59:46  1      accepted, 3299 bytes sent, 3999 received
ARP requests from .40*: for 59 addresses, .1 to .60 without .40. 11 answered, 48 did not.
```

## Notes from Ottery Loom

- Port 22 is remote sign-in to a command line, always encrypted. 3389 is remote desktop, 9100 takes print jobs, 445 is file sharing.
- Addresses are typed in by hand on each device. There is no Wi-Fi.
- Only Ines may allow a new device or a network scan. She has allowed neither this year. Our IT firm, Selkirk, said at 19:05 that it has nothing running here.
- On 3 February the printer got a new print head and power supply.
- The monitoring box tests three ports every minute and captures all traffic. Captures are overwritten after 24 hours.
- In January bobbin replaced the old file server, woolshed, which was scrapped.
- Heddle holds our patterns and sends them to the looms at 21:00 for the night run. Ines, Bram and Tilda have accounts. It logs every sign-in. Bram decides if heddle may stop.
- The switch's web page shows which MAC is on which port and can turn off a port. It forgets a device five minutes after it goes quiet.
- A knitting class uses the meeting room until 20:00. The room has network sockets.

## Your task

Tell Ines what is going on, whether Bram is right, and whether to switch the printer off. Say what to do tonight, in which order, who decides, and whom to call.
