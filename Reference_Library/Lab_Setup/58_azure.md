# Azure for Students — setup and verification

**Where it runs:** in your browser: the Azure portal and Azure Cloud Shell, a Linux shell Microsoft runs for you with the Azure CLI already signed in. Nothing is installed on your PC.

**Access and cost:** Optional. The core course stays free and offline; only this cloud lab needs an account. Read these limits before you sign up (checked on Microsoft's offer page on December 14, 2026):

- **Who can get it:** full-time students at an accredited, degree-granting two-year or four-year school, 18 or older, who verify through their school email address. Online courses and training from for-profit companies don't count. One subscription per person, and Microsoft says activations are limited and the offer lasts only while supplies last.
- **Card:** no credit card at sign-up.
- **Credit and time:** $100 of credit to use within 12 months. Microsoft's students page says you can renew yearly while you are still a student. Credit can't buy support plans, Marketplace products or some other items the offer page lists.
- **When it runs out:** when the credit or the 12 months run out, the subscription is disabled. Nothing is charged: to keep going you would have to upgrade to Pay-As-You-Go yourself by contacting Azure Support. Don't.
- **Avoiding surprises:** create only what a lesson asks for, delete it at the end (the lesson's last step does), and look at your credit under **Cost Management** in the portal. If the subscription shows no use for more than 90 days, Microsoft may remove compute resources after notice.

**Where the course uses it:** [Cloud logging and posture](../../Lessons/23_Cloud_security/23-05_cloud-logging.md), Try it Part 8, opens a database port in a network security group, tries a rule Azure refuses, closes the port, then reads all of it in the subscription's Activity Log and compares the real records with the lesson's made-up ones. It creates only an empty resource group and a network security group attached to nothing, and deletes both.

[Official download/resource route](https://azure.microsoft.com/en-us/pricing/offers/ms-azr-0170p) · [Official instructions](https://learn.microsoft.com/en-us/azure/cloud-shell/get-started/ephemeral)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick when you sign up

There is no installer. Start the sign-up from the Azure for Students page (the official route link above), sign in or verify with your school email address as Microsoft asks, and accept the offer. You end up with one subscription named **Azure for Students**. Don't upgrade it and don't add a payment method: the lab doesn't need either.

## Set it up

1. Sign in at https://portal.azure.com with the same account.

2. Click the Cloud Shell icon (`>_`) in the top bar. Choose **Bash**, then **No storage account required**, pick the **Azure for Students** subscription and click **Apply**. That is an ephemeral session: Microsoft deletes its files when the session ends, and no storage account is made (a mounted one would use credit). The first time, the portal may say the subscription isn't registered to the `Microsoft.CloudShell` namespace and register it for you.

3. Azure for Students subscriptions carry a policy that allows only some regions. Lesson 23.5's first command lists yours; on the course's subscription in December 2026 it allowed `northcentralus`, `francecentral`, `norwayeast`, `westus2` and `swedencentral`.

## Verify before starting

In Cloud Shell, `az account show --query '{name:name,state:state}' -o tsv` prints `Azure for Students` and `Enabled`. The course's run used Azure CLI 2.91.0 (`az version`).

## If the check does not pass

`Disabled` means the credit or the 12 months ran out: do Part 8 from the lesson's outputs instead. `RequestDisallowedByPolicy` on a create means the region isn't one your subscription allows: use one the policy lists. A message that a resource provider "is not registered. We are registering for you." isn't an error: the first command that uses a service in a new subscription waits while it registers, about two minutes in the course's run. Record the exact error. Don't upgrade the subscription to make something work.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Delete the lab's resource group (`az group delete -n rg-ns-m23 --yes`, then `az group exists -n rg-ns-m23` prints `false`), check that `az group list --query 'length(@)'` shows nothing you didn't make yourself, and close Cloud Shell. Sign out of the portal on a shared PC.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
