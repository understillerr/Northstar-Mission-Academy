"""New content for the five missions that used the stub template (09, 10, 11, 20, 21).

Questions and answers are drawn from each mission's own study recap and guided lab.
Hours come from the per-mission rows of 05_Reference_Library/01_Master_Roadmap.md.
"""

MISSIONS = {
    '09': {
        'folder': '09_Secure_Development_and_Delivery',
        'title': 'Secure Development and Delivery',
        'predict': 'write where you expect the proposed pipeline to expose the deployment credential',
        'questions': [
            ('An API key was committed last week, then deleted and added to `.gitignore`. Is it safe now?',
             'No. An ignore rule only stops untracked files from being added; the key is still in history and was already exposed. Revoke and rotate it, review where it was used, then clean history if your process requires it.'),
            ('A pull request from an outside contributor triggers a build job that holds deployment credentials. What is the risk, and what fixes it?',
             'Untrusted code runs where secrets are available, so it can read or exfiltrate them, or publish a release. Run untrusted changes without secrets, separate build authority from deployment authority, and require approval before privileged jobs run.'),
            ('SAST, DAST and SCA all return clean results. Is the change secure?',
             'Not proven. Each tool sees a different slice: source code, running behavior or components. None shows that business authorization is correct. Add tests for allowed and denied behavior and review the change itself.'),
            ('A failed deployment is rolled back to the previous version. What might not roll back?',
             'Database migrations, external actions such as sent messages or payments, and credentials issued during the release. Plan compatibility, backups, reconciliation and rollback triggers before deploying.'),
        ],
        'acceptance': 'The unsafe evaluator is replaced with an explicit integer parser. Tests cover a valid integer and invalid text, and a repeated Semgrep scan no longer reports the finding. The pipeline diagram marks where untrusted code runs and where secrets are available, and the release checklist includes rollback.',
    },
    '10': {
        'folder': '10_Containers_and_Workload_Isolation',
        'title': 'Containers and Workload Isolation',
        'predict': 'list which risks you expect to remain after the container is set to user=1000',
        'questions': [
            ('A container runs as user 1000 but mounts `/sensitive` read-write from the host. Is non-root enough?',
             'No. The mount gives direct access to host files that the user ID can write. Capabilities, privileged mode and host namespaces can also restore power. Mount only an application-specific path, read-only where possible, and review the combined runtime configuration.'),
            ('Why replace the image reference `example:latest`?',
             'A mutable tag can point to different content between pulls, so the deployed artifact cannot be identified or reviewed. Pin a version or digest from a trusted registry and update it deliberately.'),
            ('A NetworkPolicy manifest has been applied. Is traffic now restricted?',
             'Only if the cluster network plugin enforces NetworkPolicy. Prove enforcement by testing one allowed path and one denied path; a policy object alone is not evidence.'),
            ('A Kubernetes Secret stores a value as base64. Is it encrypted?',
             'No. Base64 is an encoding. Protect secrets with restricted RBAC, encryption at rest in the cluster datastore and narrowly scoped service accounts.'),
        ],
        'acceptance': 'The revised configuration uses an application-only volume, an identified image and bounded resources. The pod design names a service account, one allowed and one denied traffic path, and one forbidden workload configuration. The acceptance-test table marks deployment-dependent checks NOT RUN unless they were actually executed.',
    },
    '11': {
        'folder': '11_Data_Email_and_Collaboration_Security',
        'title': 'Data, Email and Collaboration Security',
        'predict': 'predict which copy of the research data is most exposed and why',
        'questions': [
            ('The database enforces tenant boundaries, but an export is shared through an anonymous link. Why does the database control not protect it?',
             'The export is a copy outside the database access path, so the link is its only control and anyone holding it can read the data. Every copy needs its own owner, access control and retention. An obscure URL is not authorization.'),
            ('You find an unexplained external forwarding rule on a mailbox. What do you do first?',
             'Preserve the evidence first: the rule, when it was created and by whom. Gather business context and review account activity, then follow the approved response procedure. Deleting it immediately can destroy evidence of compromise or break a legitimate workflow.'),
            ('A message passes SPF, DKIM and DMARC and asks to change payment details. Can you trust the request?',
             'No. Those checks show the message came from a source authorized for the domain; a compromised account still passes. Verify the request through an independent, known contact before acting.'),
            ('A user deletes a sensitive file in the application. Is the data gone?',
             'Not necessarily. Replicas, backups, exports, caches and storage media may still hold it. Define sanitization for each medium, verify the outcome where possible, and record intentional retention.'),
        ],
        'acceptance': 'The inventory covers all four copies with owner, sensitivity, readers, retention and deletion process. The simulator result shows why an owner-plus-tenant policy on the database does not cover the public export. The review ticket preserves evidence before proposing removal, and the remediation plan names an owner and a retest.',
    },
    '20': {
        'folder': '20_Specialist_Environments_and_Physical_Dependencies',
        'title': 'Specialist Environments and Physical Dependencies',
        'predict': 'list which office security practices you expect will not transfer to the controller',
        'questions': [
            ('Why not run your normal vulnerability scanner against the production controller?',
             'Scanning can disrupt fragile devices and the physical process they control, and safety and uptime come first. Assessment needs owner and specialist authorization, approved methods, a maintenance window and stop conditions.'),
            ('The controller runs an unsupported operating system that cannot be upgraded this year. What is the managed response?',
             'A documented risk entry: compensating controls such as segmentation, restricted vendor access, monitoring and removable-media control, plus residual risk, an owner and a review date. Silent neglect is not a decision.'),
            ('A vendor support account has standing remote access. What controls should apply?',
             'Access enabled only on request for a defined window, individually named accounts with MFA, approval before each session, session logging, and revocation afterwards.'),
            ('A failed drive is leaving the site. Is deleting its files enough?',
             'No. Deleting filenames does not remove recoverable content. Sanitize to suit the medium and sensitivity under the organization procedure, track custody, and record verification.'),
        ],
        'acceptance': 'The paper-only map covers power, network, the vendor account, removable media, physical access and cooling, each with an owner and response. The comparison with an office server is complete, authorization and stop conditions are defined with unknowns marked, and the risk entry has compensating controls, residual risk, an owner and a review date.',
    },
    '21': {
        'folder': '21_Professional_Practice_and_Portfolio_Review',
        'title': 'Professional Practice and Portfolio Review',
        'predict': 'predict which step of your chosen project another engineer would fail to reproduce',
        'questions': [
            ('A user reports that "the network is broken." What do you record before changing anything?',
             'Expected versus actual behavior, who and what is affected, when it started, recent changes and exact versions. Then reproduce the problem safely.'),
            ('You changed three settings and the problem went away. What do you know?',
             'You do not know which change fixed it, so the root cause is unknown. Change one factor at a time with rollback, or restore and retest to isolate the cause.'),
            ('Monthly alerts fell from 400 to 100 after a new rule. Has security improved?',
             'Not proven. Check the denominator (event volume and sources), missing telemetry and false negatives on labeled tests, and compare like periods before claiming improvement.'),
            ('A portfolio project exists only as a paper design. How do you present it?',
             'Label it as a design or simulation, state what was not tested, and name the evidence that would prove it works. Never imply it was deployed.'),
        ],
        'acceptance': 'The record states the environment, inputs and observed result. The troubleshooting log has two competing hypotheses and the evidence that separates them. The README covers setup, reproduction, expected output, limits and cleanup with no secrets, the management summary matches the handoff, and any peer review not yet held is marked planned.',
    },
}

SCORING = ('Questions: 4 points. Lab: 4 points (reproducible steps, correct evidence, justified interpretation, '
           'limitation/rollback). Teach-back: 2 points (clear explanation and appropriate next test). Suggested pass: '
           '8/10, including at least 3/4 questions and all required safety boundaries. Rework missing evidence; '
           'alternative justified designs are valid.')
