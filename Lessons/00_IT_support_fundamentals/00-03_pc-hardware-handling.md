# Lesson 0.3: Inside a PC: hardware and safe handling

Module 0: IT support fundamentals · about 60 minutes · status: reviewed · facts checked 2026-11-27

## Why this matters

Plenty of help desk tickets are about hardware: a laptop that won't start, a desktop that beeps, a drive that clicks, a battery that has started to bulge. Level 1 rarely opens a computer, but it has to know what is inside one well enough to read the symptoms, ask the right questions, and send the ticket to the right place with the right warning. The technician who does open the case has to do it without destroying a part with static, getting a shock or lifting something that injures them.

CompTIA gives hardware a quarter of the A+ Core 1 (220-1201) exam: the Hardware domain is 25 percent, and the Hardware and Network Troubleshooting domain, which lists the symptoms each kind of fault produces, is another 28 percent. Safety is in Core 2 (220-1202) objective 4.4, "use common safety procedures".

There is a security side too. Every drive you handle holds someone's data, and a part that leaves the building in a repair bag or a recycling bin takes that data with it.

## Before you start

This lesson builds on [A troubleshooting method](00-02_troubleshooting-method.md) (Lesson 0.2) and uses Northstar's help desk rules from [The help desk and the support ticket](00-01_help-desk-tickets.md) (Lesson 0.1). It needs no lab and no tools. The Try it parts are written answers.

What a processor, memory and storage actually do (registers, caches, why memory forgets when the power goes off) is taught in Module 2, in the lesson named at the end of this section. This lesson is the technician's side: what the parts look like, where they sit, what goes wrong with them, and how to handle them. Read the two in either order.

Northstar's rules in this lesson (who may open a device, what level 1 does with a hardware symptom) are made up for this course, like the rest of Northstar. The beep pattern in the first worked example belongs to an invented model.

**If you have not read one of these, this is enough to start:**

- [CPU, memory and storage](../02_How_computers_work/02-02_hardware-basics.md) (Lesson 2.2): The processor (CPU) carries out a program's instructions. RAM, or memory, holds running programs and their data and loses them when the power goes off. Storage, such as an SSD, keeps data without power.

## What you'll be able to do

- Name the main parts inside a desktop and a laptop and say what each one does.
- Tell DIMMs from SO-DIMMs, and SATA drives from M.2 and NVMe drives, by sight and by description.
- Read a hardware symptom, say which kind of part CompTIA links it to, and decide what level 1 does next.
- Follow the safe procedure for working inside a computer: power off, unplug, discharge, ground yourself, handle by the edges.
- Recognize the hazards that stop work at once: a swollen battery, a burning smell, a load too heavy to lift alone.

## The parts inside a PC and the symptoms that point to them

### The problem

A ticket arrives: "Computer makes three beeps and the screen stays black." Level 1 can't see inside the machine, and the user doesn't know what a beep means. Is this the monitor, the memory, the power supply or the hard drive? Without a picture of what is inside the box, every hardware ticket sounds the same, and they all get escalated with the note "hardware problem".

### The motherboard and its form factor

The **motherboard** is the main circuit board inside a computer that connects every other component and lets them communicate. HP's glossary lists what sits on one:

| Part | What it does |
|---|---|
| CPU socket | Holds the processor and connects it to the board |
| Memory slots | Hold RAM modules, usually 2 or 4 in desktops |
| M.2 slots | Hold compact SSDs directly on the board |
| PCIe expansion slots | Accept graphics cards, network cards and other add-in cards |
| SATA ports | Connect 2.5-inch and 3.5-inch drives with cables |
| Power connectors | Receive power from the power supply for the board and processor |
| Firmware chip | Stores the BIOS or UEFI firmware that starts the computer |
| Rear I/O panel | Provides USB, network, audio and display ports on the back |
| Front panel headers | Connect the case's power button, front USB ports and audio jacks |

A **form factor** is a standard size and shape for a part, so that it fits the case or slot built for it. For motherboards, HP gives the common ones as ATX (12 by 9.6 inches, several PCIe slots and up to 4 memory slots), microATX (9.6 by 9.6 inches, fewer PCIe slots) and Mini-ITX (6.7 by 6.7 inches, one PCIe slot and usually 2 memory slots). CompTIA's objective 3.5 lists the same three families.

Laptops are different. HP notes that a laptop's motherboard is a custom design for its own case, its processor is usually soldered to the board, and memory and storage may be soldered too. A help desk technician should never promise a laptop upgrade before checking the model's specifications.

### Power, memory and storage

The **power supply unit (PSU)** converts alternating current from the wall outlet into the direct current a computer's parts need. HP names its three main outputs as 12 V, 5 V and 3.3 V, with the 12 V output carrying most of the load, and describes the wattage on the label as the most power the unit can supply, not what it pushes into the parts. CompTIA's objective 3.6 also lists input voltage (110 to 120 V or 220 to 240 V AC), the 20+4 pin motherboard connector, modular and redundant power supplies. Laptops, mini PCs and many all-in-ones use an external power adapter instead, and many laptops now charge over USB-C. HP adds that a PSU shuts itself down safely when it detects a fault such as an overload or a short circuit.

Memory comes on small boards called modules. A **Dual In-line Memory Module (DIMM)** is what most people call a stick of RAM: a board of memory chips with a row of contacts along one edge that plugs into the motherboard. A **Small Outline DIMM (SO-DIMM)** is the compact version, about half as long, built for laptops and small form factor desktops. Corsair notes that DDR4 and DDR5 desktop DIMMs both have 288 pins but their notch sits in a different place, so neither fits the other's slot. The notch is how you tell them apart without a label.

Storage comes in more shapes. CompTIA's objective 3.4 lists hard drives (spinning disks in 2.5-inch and 3.5-inch sizes) and solid-state drives, with the interfaces SATA, NVMe and PCIe and the form factors M.2 and mSATA. Two words cause most of the confusion:

- **M.2** is a form factor: a small card-shaped drive that plugs straight into a slot on the motherboard. It is a shape, not a speed. Sandisk puts it plainly: an M.2 drive can run over SATA or over NVMe.
- **Non-volatile Memory Express (NVMe)** is the protocol fast SSDs use over the PCIe interface. Sandisk's comparison gives SATA SSDs a maximum of about 600 MB/s and NVMe drives many times more.

Sandisk also explains how to tell them apart by eye: NVMe M.2 drives usually have one notch in the connector (an M key), SATA M.2 drives usually two (B+M). It adds a warning worth repeating at the help desk: check the motherboard manual, because a drive that physically fits a slot may still not work in it.

Cooling completes the picture. CompTIA's objective 3.5 lists fans, heat sinks, thermal paste and pads, and liquid cooling under cooling. When cooling is blocked or fails, the computer overheats: [A troubleshooting method](00-02_troubleshooting-method.md) (Lesson 0.2)'s laptop with a dead fan is the usual story, and Dell warns that blocked air vents cause overheating.

### Power-on self-test

When you press the power button, the computer runs a **power-on self-test (POST)** before it loads the operating system. Dell describes it as a quick check-up the computer does every time it turns on, verifying parts such as the processor, memory and graphics card and checking the display. If POST passes, you see the manufacturer's logo and the operating system starts. If it fails, the computer may sit at a black screen or a frozen logo, and it may report why with a pattern of beeps or flashing lights. Dell's advice is to note the pattern and look it up in that model's manual, because the codes differ from model to model.

### Symptoms and the parts they point to

CompTIA's Core 1 troubleshooting objectives sort common symptoms by the kind of part involved. This table follows that grouping. The last column is Northstar's level 1 rule for each, made up for this course.

| Symptom | CompTIA groups it under | Northstar level 1 does |
|---|---|---|
| No power at all | Motherboards, RAM, CPUs and power (5.1) | Check the outlet, cable and adapter light; hard reset; then level 2 |
| POST beeps or flashing lights, blank screen | 5.1 | Record the exact pattern and the model; look it up; then level 2 |
| Overheating, random shutdown | 5.1 | Check the vents and surface; then level 2 for a cooling check |
| Inaccurate system date or time | 5.1 | Correct the time; if it keeps losing it, level 2 |
| Burning smell, swollen capacitors | 5.1 | Stop: user powers off and unplugs; level 2; do not use the device |
| Grinding or clicking noises, "bootable device not found", S.M.A.R.T. failure, missing drive | Drive and RAID issues (5.2) | Ask whether the user's files are backed up; level 2 at once so they can try to save data |
| Swollen battery | Mobile devices (5.4) | Stop: user stops using it and unplugs it; level 2; never press, puncture or pry |

The point isn't to diagnose from the help desk. It is to send the ticket with the clue that saves level 2 a trip, and to recognize the few symptoms that are a safety or data emergency.

### Worked example: three beeps at the finance desk

The ticket from Mina Khan (`mkhan`) says: "Desktop makes three beeps and the screen stays black. It worked yesterday." Ana Vega (`avega`) works it with the method from [A troubleshooting method](00-02_troubleshooting-method.md) (Lesson 0.2).

**Identify.** Ana asks the five questions. The beeps started this morning. The power light comes on and the fans spin; the monitor says "No signal". Nothing was changed, but the cleaners moved the desk last night. Ana gets the asset tag and the model from the sticker: an NS-DT-0144, a desktop of a model Northstar buys (the model and its codes are made up).

**Theory and test, level 1 part.** Dell's no-POST guidance gives level 1 the safe checks, and Ana follows them: confirm the power cable is firm at both ends, do a hard reset (shut down, unplug, hold the power button 15 to 20 seconds, reconnect), and disconnect everything but the keyboard and mouse. Still three beeps. Ana opens the model's manual, which lists three beeps as "memory not detected". A desk move can jolt a module loose; a failed module is also possible. Both theories need the case open, which Northstar keeps for level 2.

**Escalate.** Ana's note: "Three beeps, no video, since this morning; desk moved last night. Manual: 3 beeps = memory not detected. Power, hard reset and peripherals checked; same result. Theory: memory module unseated by the move, or failed. User on a loan laptop." The second worked example picks up from here.

### Check your understanding

1. What is the difference between a DIMM and a SO-DIMM, and where would you find each?
2. A user says their new "M.2 drive" should be fast but it isn't. What could explain that?
3. Why does Ana look up the beep pattern in the model's manual instead of a general list?

## Safe handling: static, power, batteries and lifting

### The problem

Level 2's technician, Diana Morales (`dmorales`), is about to open Mina's desktop. The fix will probably take two minutes. There are many ways to make it worse: a spark of static that kills the new memory module, a shock from equipment left plugged in, a part laid on a carpet, a screw dropped inside the case. CompTIA's objective 4.4 lists the safety procedures, and vendors' service guides explain them. This section puts them together.

### Electrostatic discharge

**Electrostatic discharge (ESD)** is static electricity built up on your body or an object jumping to an electronic part. Dell's safety article warns that it can permanently damage memory modules, processors and motherboards, and that a discharge you can't see can still destroy them. Dry air and synthetic clothing make it worse: Dell suggests working on a non-carpeted surface in a room at 40 to 60 percent humidity, and not wearing fleece or polyester.

The defenses, from CompTIA's list and Dell's procedure:

- Ground yourself before touching anything inside: touch an unpainted metal surface of the computer, such as the metal panel around the rear ports, for at least 5 seconds.
- Wear an **ESD strap**, a wrist strap connected to a grounded metal object, for the whole job. Dell recommends one; CompTIA lists ESD straps and ESD mats, which give the parts a grounded surface to rest on.
- Touch grounded metal again every few minutes, especially after moving around.
- Hold parts by their edges or brackets. Never touch gold contacts, pins or circuits.
- Keep new parts in their **antistatic bag**, the shielding bag a part ships in, until you install them, and put removed parts into one.

### Power off, unplug, discharge

CompTIA's personal safety list starts with "disconnect power before repairing PC". Dell's steps before opening a device are more specific:

1. Save and close everything, then shut down fully. Sleep and restart don't count. Wait until all lights are off and the fans have stopped.
2. Unplug the power cable from the outlet and the device, or the adapter from a laptop.
3. Remove the battery if it is removable. Many laptops have a battery that isn't, and the manual says how to disconnect it.
4. Disconnect everything else: network cable, USB devices, monitors, the dock. Eject cards and discs.
5. Hold the power button for 15 to 20 seconds to drain the power left in the system.
6. Ground yourself on unpainted metal.

Afterward, Dell's list runs in reverse, with one warning worth remembering: loose screws left inside a device can cause short circuits. Count them back in.

The same guidance covers the cables around the work. Pull a cable by its plug or pull-tab, never the cable; use grounded three-prong outlets and never remove a ground pin. CompTIA's objective 4.4 calls keeping equipment connected to ground **equipment grounding**.

![Dell's six steps before opening a PC, in order: shut down fully, unplug the power, remove a removable battery, disconnect everything else, hold the power button 15 to 20 seconds, ground yourself on unpainted metal. Wear an ESD strap while working; afterward run the list in reverse and count the screws back in.](assets/00-03-before-you-open.svg)

### Batteries, heat and the rest of the safety list

Damaged batteries are the hazard a help desk is most likely to meet, and Dell warns that they pose fire and chemical exposure risks. Dell's guidance: don't use a battery that is dented, punctured, swollen or leaking. For a swollen battery: stop using the laptop, disconnect AC power, don't try to remove a battery that is stuck, and never puncture or press on it. Keep loose batteries away from coins, keys and paper clips, which can short them, and recycle them through an e-waste program rather than the trash. CompTIA's objective 4.5 adds that a **material safety data sheet (MSDS)** is the document to check for how to handle and dispose of batteries, toner and other materials.

The rest of CompTIA's 4.4 list is short and practical: fire safety, safety goggles, an air filter mask, cable management so nobody trips, proper storage of parts, and lifting technique. Dell's lifting guidance: never lift more than 23 kg (50 pounds) without help; plan the lift; bend at the knees and hips, not the waist; keep the load close and lift with your legs; turn by moving your feet, not by twisting. Dell's last line on lifting is the one to remember: when in doubt, use two people.

### Data leaves with the hardware

One more habit belongs here, though it isn't on the safety list. A drive or a laptop that goes out for repair, back to a vendor under warranty, or into recycling still holds the user's data unless someone removed it properly. [CPU, memory and storage](../02_How_computers_work/02-02_hardware-basics.md) (Lesson 2.2) explains why deleting files isn't enough, and Module 25 teaches how drives are sanitized. At the help desk the rule is simpler: a device with data on it doesn't leave Northstar without the security team's process (made up for this course, as Northstar's rules are).

### Worked example: reseating the memory in NS-DT-0144

Diana picks up Ana's escalation and works on the bench, not the user's desk.

1. **Prepare.** The technician confirms the desktop is fully off (it already was), unplugs it and disconnects the monitor, keyboard, mouse and network cable. They hold the power button for 20 seconds, then move the desktop onto the ESD mat on the bench. It weighs about 8 kg, a one-person lift with bent knees.
2. **Ground.** They put on the ESD strap and clip it to the bench's grounding point (Northstar's bench is made up for this course). They touch unpainted metal on the case for 5 seconds as well.
3. **Open and look.** They remove the side panel and put the screws in a tray. There are two DIMM slots, and one module sits slightly raised at one end. That matches Ana's theory: the memory came loose in the move.
4. **Reseat.** They open the slot's clips, lift the module out by its edges, check that the notch lines up with the slot, and press the module down evenly until both clips close. They don't touch the gold contacts.
5. **Close and verify.** They count the screws back in, refit the panel, reconnect the cables and power on. There are no beeps, the logo appears, and then Windows starts. The system reports the full amount of memory.
6. **Document.** "Memory module unseated (one end raised), most likely from the desk move. Reseated on the ESD bench; POST clean, full memory detected. Returned to user." Ana's escalation note made this a ten-minute job.

Two things Diana did not do: open the case on the user's carpeted floor, and swap in a new module "to be safe". Reseating tested the theory with one change.

### Check your understanding

4. Why does Diana hold the power button for 20 seconds after unplugging?
5. A user brings a laptop whose case has started to bulge near the touchpad. What do you tell them, and what don't you do?
6. Name three items from CompTIA's objective 4.4 safety list besides ESD straps.

## Common mistakes

**Treating every hardware ticket the same.** "Hardware problem" with no symptom, pattern or model makes level 2 start from nothing. Record the exact beeps, lights, noises and the model.

**Working on a computer that is asleep or plugged in.** Sleep isn't off. Shut down fully, unplug, remove or disconnect the battery and drain the power first.

**Skipping the ESD steps for a quick job.** Static damage needs only one touch. Ground yourself and handle parts by the edges even for a two-minute reseat.

**Assuming M.2 means fast or compatible.** M.2 is a shape. Check whether the drive and the slot are SATA or NVMe in the manual.

**Pressing on, prying or charging a swollen battery.** Stop using the device, unplug it and escalate.

## Try it

This exercise takes about 30 minutes. It needs no lab: write your answers, then compare them with the Try it answers at the end of the lesson.

**Part 1: Read the symptom**

Purpose: link a symptom to a kind of part and decide what level 1 does.

Do: for each ticket, write which group CompTIA puts the symptom under and what Northstar's level 1 does next.

1. "My laptop's clock is wrong every morning, even after I fix it."
2. "There's a clicking noise from my desktop and now it says no bootable device."
3. "I smelled burning plastic from under my desk, then the PC switched off."
4. "My phone's back has lifted away from the screen."

Expected: a group and a level 1 action for each.

If it differs: use the symptoms table in "Symptoms and the parts they point to".

**Part 2: Find the safety mistakes**

Purpose: spot unsafe steps before they cost a part or an injury.

Do: a new technician wrote these notes. List every mistake and what should have happened.

> Put the laptop to sleep and opened the bottom panel on the office carpet. Pulled the memory out by holding the gold edge. Set it on the carpet while I unpacked the new module from its bag. The battery looked puffy, so I pressed it flat to get the panel back on. Then carried the 30 kg UPS to the server room by myself.

Expected: at least five mistakes, each with the safe alternative.

If it differs: compare each sentence with "Electrostatic discharge", "Power off, unplug, discharge" and "Batteries, heat and the rest of the safety list".

**Part 3: Name the part**

Purpose: identify parts from the descriptions a vendor sheet or a user gives you.

Do: name each.

1. A memory module about half as long as a desktop one, from a laptop.
2. A small drive card with two notches in its connector.
3. A motherboard 6.7 by 6.7 inches with one expansion slot.
4. The check a computer runs on its parts before loading the operating system.

Expected: four names.

If it differs: re-read "The motherboard and its form factor", "Power, memory and storage" and "Power-on self-test".

## Summary

- The motherboard connects everything: CPU socket, memory slots, M.2 and SATA storage connectors, PCIe slots, power connectors and the firmware chip. ATX, microATX and Mini-ITX are its common form factors; laptop boards are custom and often have soldered parts.
- The PSU turns wall AC into 12 V, 5 V and 3.3 V DC; laptops use an external adapter.
- DIMMs are desktop memory, SO-DIMMs the smaller laptop version; DDR4 and DDR5 modules have their notch in different places.
- M.2 is a shape; a drive in it may be SATA (about 600 MB/s at most) or NVMe over PCIe (much faster). Check the manual for what a slot supports.
- POST checks the parts at power-on; beep and light codes differ by model, so record them and look them up in that model's manual.
- CompTIA groups symptoms by part. Level 1's job is to record the clue, do the safe checks and escalate, and to stop at once for a burning smell, a swollen battery or a failing drive holding unbacked-up data.
- Before working inside: shut down fully, unplug, remove or disconnect the battery, drain the power, ground yourself, use an ESD strap and mat, and handle parts by the edges.
- Don't use or press a swollen battery; recycle batteries; check the MSDS for disposal; get help for anything over 23 kg; data leaves with the hardware.

### Key terms

- **Motherboard:** The main circuit board inside a computer that connects every other component and lets them communicate.
- **Form factor:** A standard size and shape for a part, so it fits the case or slot built for it.
- **Power supply unit (PSU):** The part that converts alternating current from the wall into the direct current a computer's parts use.
- **Dual In-line Memory Module (DIMM):** A desktop memory module: a board of memory chips with contacts along one edge that plugs into the motherboard.
- **Small Outline DIMM (SO-DIMM):** The smaller memory module used in laptops and small form factor desktops.
- **M.2:** A small card-shaped storage form factor that plugs straight into the motherboard and can carry SATA or NVMe drives.
- **Non-volatile Memory Express (NVMe):** The protocol fast solid-state drives use over the PCIe interface.
- **Power-on self-test (POST):** The check a computer runs on its main parts each time it is switched on, before the operating system loads.
- **Electrostatic discharge (ESD):** Static electricity on a person or object jumping to an electronic part, which can damage it.
- **ESD strap:** A wrist strap connected to grounded metal that keeps the wearer's static charge drained while they work.
- **Antistatic bag:** The shielding bag that protects electronic parts from static while they are stored or moved.
- **Equipment grounding:** Keeping equipment connected to electrical ground, for example through a grounded three-prong outlet with its ground pin in place.
- **Material safety data sheet (MSDS):** The document that says how to handle and dispose of a material such as a battery or toner safely.

## Check your answers

1. **A DIMM is a full-size desktop memory module; a SO-DIMM is the smaller version, about half as long,** used in laptops and small form factor desktops.
2. **M.2 is only a shape.** The drive may be a SATA M.2 drive, limited to about 600 MB/s, or an NVMe drive sitting in a slot that only supports SATA. Check the drive and the motherboard manual.
3. **Because beep and light codes differ from model to model.** Dell's guidance is to look them up in that model's user manual.
4. **To drain the power left in the system** after it is unplugged, as Dell's procedure says, before touching anything inside.
5. **Stop using it, unplug it and escalate to level 2.** Don't press, puncture, pry or charge the battery, and don't try to remove it if it is stuck.
6. **Any three of:** ESD mats, equipment grounding, proper component handling and storage, cable management, antistatic bags, compliance with government regulations, disconnecting power before repairing a PC, lifting techniques, fire safety, safety goggles, an air filter mask.

**Try it answers.**

1. Part 1: (1) Motherboards, RAM, CPUs and power (inaccurate system date or time): correct the time and, because it keeps losing it, send to level 2. (2) Drive issues (clicking, bootable device not found): ask whether the files are backed up and escalate to level 2 at once so they can try to save data. (3) Motherboards, RAM, CPUs and power (burning smell): the user powers off and unplugs, doesn't use the PC, level 2; Northstar treats this as a stop-now symptom. (4) Mobile devices (swollen battery): stop using the phone, unplug it, never press or pry, level 2.
2. Part 2: (1) Sleep isn't off: shut down fully, unplug, disconnect the battery and drain the power. (2) Carpet: work on a hard surface or an ESD mat, with an ESD strap. (3) Holding the gold edge: hold modules by their edges only. (4) Setting the module on the carpet: put removed parts in an antistatic bag or on an antistatic surface. (5) Pressing a swollen battery: never press or puncture it; stop and escalate. (6) Carrying 30 kg alone: anything over 23 kg (50 pounds) is a two-person or equipment lift.
3. Part 3: (1) A SO-DIMM. (2) An M.2 drive, most likely SATA (B+M key); NVMe drives usually have one notch. (3) Mini-ITX. (4) The power-on self-test (POST).

## Sources and further reading

Sources and facts checked as of November 27, 2026. Northstar's people, devices, the desktop model NS-DT-0144 and its beep code, and Northstar's level 1 rules are made up for this course.

- CompTIA, [A+ 220-1201 V15 Certification Exam Objectives](https://lecbyo.files.cmp.optimizely.com/download/34be017cb73211ef8985a6f347fbf652) (Exam Objectives Document Version 4.0): domain weights (Hardware 25 percent, Hardware and Network Troubleshooting 28 percent); objective 3.3 (DIMM, SODIMM, DDR, ECC); 3.4 (hard drive sizes, SSD interfaces NVMe, SATA, PCIe, form factors M.2 and mSATA); 3.5 (ATX, microATX, ITX; cooling: fans, heat sink, thermal paste and pads, liquid); 3.6 (input 110 to 120 VAC and 220 to 240 VAC, outputs 3.3 V, 5 V, 12 V, 20+4 pin connector, modular and redundant supplies); 5.1, 5.2 and 5.4 common symptoms.
- CompTIA, [A+ Core 2 (220-1202) V15 Certification Exam Objectives](https://lecbyo.files.cmp.optimizely.com/download/cefedfb2b8a511ef809306d06d323538) (Exam Objectives Document Version 4.0): objective 4.4 (ESD straps and mats, electrical safety and equipment grounding, component handling and storage, cable management, antistatic bags, compliance with government regulations, personal safety: disconnect power before repairing a PC, lifting techniques, fire safety, safety goggles, air filter mask) and 4.5 (MSDS for handling and disposal; battery and toner disposal).
- HP, [Motherboards](https://www.hp.com/us-en/tech-takes/components/glossary/motherboards.html) (HP Tech Takes glossary, October 28, 2026): definition, parts table, form factor sizes, laptop boards and soldered parts.
- HP, [Power supplies](https://www.hp.com/us-en/tech-takes/components/glossary/power-supplies.html) (HP Tech Takes glossary, October 28, 2026): AC to DC, 12 V, 5 V and 3.3 V outputs, wattage, fault shutdown, external adapters.
- Corsair, [DIMM vs UDIMM vs RDIMM vs SODIMM vs CUDIMM](https://www.corsair.com/explorer/diy-builder/memory/dimm-vs-udimm-vs-rdimm-vs-sodimm-vs-cudimm-whats-the-difference/): what a DIMM and a SO-DIMM are; DDR4 and DDR5 DIMMs have 288 pins with the notch in different places.
- Sandisk, [NVMe vs SATA SSDs](https://www.sandisk.com/topics/nvme-vs-sata-ssds): M.2 is a form factor that can run SATA or NVMe; SATA up to 600 MB/s; M key and B+M key notches; check the motherboard manual.
- Dell, [Computer Won't POST](https://www.dell.com/support/contents/en-us/article/product-support/self-support-knowledgebase/fix-common-issues/no-post): what POST checks, no-POST signs, the power, hard reset and external device checks, beep and LED codes vary by model.
- Dell, [Electrical Safety for Dell Product Repair: ESD Protection and Precautions](https://www.dell.com/support/kbdoc/en-us/000137973/esd) (article 000137973, last modified July 27, 2026): ESD and its damage, the grounding procedure, humidity and clothing, steps before and after working inside a device, cable and outlet safety, lifting (23 kg, 50 pounds), battery warnings and swollen batteries.

---

Previous: [A troubleshooting method](00-02_troubleshooting-method.md) (Lesson 0.2)

[Module 0 overview](00_Module_overview.md)

Next: [Accounts, passwords and access requests](00-04_account-support.md) (Lesson 0.4)
