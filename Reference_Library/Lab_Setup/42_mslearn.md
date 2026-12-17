# Microsoft Learn — setup and verification

**Where it runs:** in your browser: Microsoft Learn and the Azure Data Explorer web UI. Nothing is installed.

**Access and cost:** Free training. The module lists an Azure subscription as a prerequisite, and its first exercise says you need an Azure account; its exercises use Microsoft's public `help` cluster. The course hasn't checked whether that cluster opens with a Microsoft account that has no subscription. If the web UI asks for a subscription or a card, stop: the part is optional.

**Where the course uses it:** [Searching and correlating events](../../Lessons/15_Detection_engineering/15-01_event-search.md), Try it Part 8 (optional) works through the module "Write your first query with Kusto Query Language" on the `StormEvents` sample table, ending with its challenge.

[Official download/resource route](https://learn.microsoft.com/training/modules/write-first-query-kusto-query-language) · [Official instructions](https://learn.microsoft.com/en-us/training/)

Publisher pages and requirements can change. Review the current instructions before you start; record what you actually see, not an assumed version from a screenshot.

## What to pick when you sign up

Sign in to Microsoft Learn with any Microsoft account if you want your progress saved; reading needs no sign-in. In the Azure Data Explorer web UI, sign in with the account you used for Lesson 15.1 Part 6's free cluster.

## Set it up

1. Open the module (official route above) and read units 1 and 2.

2. At https://dataexplorer.azure.com/ choose Query, then Add, Connection, type `help` and add it.

3. Expand help, then Samples, and find StormEvents.

## Verify before starting

`StormEvents | take 5` returns five rows.

## If the check does not pass

If the help connection is refused or asks for a subscription, stop and do Part 6 on your free cluster instead. Record the exact message. Record the exact error. Never pay or start a trial to make a step work: every part that uses this site is optional.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. Close the web UI tab and sign out on a shared PC.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
