# SEED Labs — setup and verification

**Where it runs:** in VirtualBox on your PC: the SEED VM, a pre-built 64-bit Ubuntu 20.04 image.

**Access and cost:** Free: the lab handouts are licensed CC BY-NC-SA 4.0 and the SEED VM image is free. SEED's books and video lectures are paid and not needed.

**Where the course uses it:** [Memory safety and memory corruption](../../Lessons/20_Secure_development_and_supply_chain/20-02_memory-safety.md), Try it Part 6 (optional) does the Buffer-Overflow Attack Lab (Set-UID Version) Tasks 1 to 3, 9.a and 9.b.

[Official download/resource route](https://seedsecuritylabs.org/Labs_20.04/Software/Buffer_Overflow_Setuid/) · [Official instructions](https://github.com/seed-labs/seed-labs/blob/master/manuals/vm/seedvm-manual.md)

Publisher pages and requirements can change. Review the current instructions before you start; record what you actually see, not an assumed version from a screenshot.

## What to pick when you sign up

In VirtualBox, follow the SEED VM manual: type Ubuntu (64-bit), 2 GB of memory recommended (1 GB minimum), the downloaded .vdi as the existing hard disk, VMSVGA graphics, NAT networking.

## Set it up

1. Download the SEED VM image from the link in the SEED VM manual (official instructions above) and create the VM as the manual says.

2. Inside the VM, download Labsetup.zip and Buffer_Overflow_Setuid.pdf from the lab page.

## Verify before starting

The SEED VM boots to its desktop and a terminal opens.

## If the check does not pass

If the VM shows a black screen, check the graphics controller is VMSVGA. The lab turns address randomization off inside the SEED VM only: never do that on your PC or other lab guests. Record the exact error. Never pay or start a trial to make a step work: every part that uses this site is optional.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. Shut the SEED VM down. Delete it in VirtualBox (Remove, Delete all files) when you're done with the lab.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
