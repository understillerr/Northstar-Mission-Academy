# AWS Free Plan: setup and verification

**Where it runs:** in your browser: the AWS Management Console and AWS CloudShell, a Linux shell AWS runs for you with the AWS CLI already signed in. Nothing is installed on your PC.

**Access and cost:** Optional. The core course stays free and offline; only optional cloud steps need an account. Read these limits before you sign up (checked on AWS's Free Tier pages on December 14, 2026):

- **Who can get it:** new AWS customers. An account you or your organization had before doesn't qualify. It isn't a student offer: AWS's pages set no student condition.
- **Card:** AWS's FAQ says most new customers can sign up without a payment method, but AWS may ask for one, for example to verify your identity. It asked the course for a credit card in December 2026. If it asks you and you don't want to give one, stop: nothing in the course needs AWS.
- **Credit and time:** $100 of credit at sign-up, and up to $100 more for completing activities AWS lists. Choose the **Free** plan, not **Paid**. The Free plan ends after six months or when the credits are used up, whichever comes first, and it can't be extended.
- **When it runs out:** AWS closes the account automatically. It keeps your content for 90 days, then deletes the account and everything in it, unless you upgrade within that time. AWS says the Free plan doesn't incur charges: charges start only if you upgrade to the Paid plan, and an upgrade can't be undone. Some actions upgrade an account automatically, such as joining an AWS Organization or setting up Control Tower: don't.
- **Avoiding surprises:** create only what a lesson asks for, delete it at the end, and watch your remaining credits on the Free Tier page of Billing and Cost Management. AWS's terms say a Free plan account shouldn't hold sensitive data.

**Where the course uses it:** nowhere you need it. When the course tried to open a Free plan account in December 2026, sign-up asked for a credit card, so the course's real-cloud practice runs in Azure instead ([Cloud logging and posture](../../Lessons/23_Cloud_security/23-05_cloud-logging.md), Try it Part 8, with the "Azure for Students" setup page). Lessons 23.3, 23.5 and 23.7 explain what AWS's own tools show (the IAM policy simulator, CloudTrail event history, `aws sts get-caller-identity` and the Tag Editor) as reading only, with no account steps, so you learn AWS without an AWS account.

[Official download/resource route](https://aws.amazon.com/free/) · [Official instructions](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/free-tier-plans.html)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick when you sign up

There is no installer. Sign-up asks you to choose a plan: choose **Free**, not **Paid**. Don't start sign-up from a link in an email or ad: use the official route above.

## Set it up

1. Sign in to the AWS Management Console and stay in one Region: CloudTrail event history and CloudShell's files are kept per Region.

2. Use AWS CloudShell for any commands. AWS says it costs nothing extra, comes with the AWS CLI version 2, and keeps up to 1 GB in your home folder per Region, deleted 120 days after your last session there.

## Verify before starting

The account's plan is **Free**. Nothing in this course checks it for you: the course hasn't run AWS steps.

## If the check does not pass

If the account is on the **Paid** plan, you can be charged: AWS says an upgrade can't be undone. Don't use it for this course. Record the exact error of anything that fails, and don't upgrade the account to make something work.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Delete whatever you made, close CloudShell and sign out. If you won't use the account again, closing it yourself is safer than waiting for the plan to end.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
