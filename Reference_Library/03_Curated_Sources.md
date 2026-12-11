# Curated primary sources

These references supplement original teaching material; the course does not reproduce their full text. Read the relevant section rather than every document. Check the current edition and your product version when applying a source. Older foundational publications are identified. Online access is needed for research; core teaching and questions work offline.

## systems

[Microsoft: processes and threads](https://learn.microsoft.com/en-us/windows/win32/procthread/processes-and-threads)

Read process/thread distinctions and compare with your Java experience.

## network

[Wireshark User’s Guide](https://www.wireshark.org/docs/wsug_html_chunked/)

Use capture/display concepts to connect packets to addressing and transport behavior.

## protocols

[RFC Editor: TLS 1.3, RFC 8446](https://www.rfc-editor.org/rfc/rfc8446)

Read the introduction and handshake overview; distinguish encryption from application authorization.

## windows

[Microsoft Sysinternals: Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

Review event types and configuration limits before proposing a logging requirement.

## linux

[Ubuntu: command-line tutorial](https://ubuntu.com/tutorials/command-line-for-beginners)

Practice navigation and permissions in your own lab; compare shell text with PowerShell objects.

## ad

[Microsoft: securing Active Directory](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory)

Read the introduction and a relevant privileged-access section; identify assumptions about your lab.

## iam

[AWS IAM security best practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)

Identify short-lived credentials, least privilege and access review guidance; separate general principles from AWS details.

## python

[Python official tutorial](https://docs.python.org/3/tutorial/)

Read data structures, modules and errors. Compare each with the equivalent Java concept.

## git

[Pro Git book](https://git-scm.com/book/en/v2)

Read branches, remotes and merge workflow; reproduce a safe local review/change example.

## nist

[NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)

Use the framework to connect a technical control to an organizational outcome.

## attack

[MITRE ATT&CK](https://attack.mitre.org/)

Choose one relevant behavior and distinguish its description from evidence that it occurred locally.

## kql

[Microsoft: Kusto Query Language overview](https://learn.microsoft.com/en-us/kusto/query/)

Review filtering, aggregation and joins; explain the fields and time assumptions of a query.

## vuln

[FIRST: Common Vulnerability Scoring System](https://www.first.org/cvss/)

Read scoring concepts and explain why technical severity is only one input to remediation priority.

## ir

[NIST SP 800-61 Revision 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final)

Use incident-response guidance to review roles, preparation and response/recovery decisions.

## forensics

[NIST SP 800-86: forensic techniques](https://csrc.nist.gov/pubs/sp/800/86/final)

Foundational 2006 publication: use evidence principles, then verify modern platform-specific acquisition details separately.

## asvs

[OWASP Application Security Verification Standard](https://asvs.owasp.org/)

Select applicable authentication/authorization/input-handling requirements and turn them into tests.

## ssdf

[NIST Secure Software Development Framework](https://csrc.nist.gov/projects/ssdf)

Read the published framework and check publication status before adopting a revision. Map a practice to evidence in your pipeline.

## crypto

[OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)

Review salts, password-hashing choices and work factors; use maintained libraries rather than implementing cryptography.

## cloud

[AWS shared responsibility model](https://aws.amazon.com/compliance/shared-responsibility-model/)

Map responsibility for a selected service, then consult that service’s own documentation for specifics.

## kubernetes

[Kubernetes security checklist](https://kubernetes.io/docs/concepts/security/security-checklist/)

Choose API, workload and network controls and describe how enforcement would be verified.

## architecture

[NIST SP 800-207: Zero Trust Architecture](https://csrc.nist.gov/pubs/sp/800/207/final)

Study trust assumptions and policy decisions; avoid reducing the architecture to one product.

## email

[RFC Editor: DMARC specification](https://www.rfc-editor.org/info/rfc9989)

Read the specification summary and authentication/alignment concepts; follow its related and updated documents as needed.

## wstg

[OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)

Choose a test relevant to the local toy API and translate it into a bounded authorized test case.

## malware

[NSA Ghidra documentation](https://github.com/NationalSecurityAgency/ghidra)

Review the official documentation and use only a benign program you own for this course.

## grc

[NIST SP 800-53 Revision 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)

Use the control catalog as a reference; select applicable controls and distinguish design from operating evidence.

## ai

[OWASP GenAI Security Project](https://genai.owasp.org/)

Review prompt-injection and excessive-agency risks and map them to independent application controls.

## ot

[NIST SP 800-82 Revision 3: OT security](https://csrc.nist.gov/pubs/sp/800/82/r3/final)

Read scope and operational considerations; compare safety/availability constraints with office IT.

## nice

[NIST NICE Framework resource center](https://www.nist.gov/itl/applied-cybersecurity/nice/nice-framework-resource-center)

Map a career target to tasks, knowledge and skills; assess your evidence rather than counting tool names.


## Research record

For each section record: title, author/publisher, URL, access date, document version, specific section, claim, local applicability, verification method and uncertainty. Do not treat a framework, blog or tool name as proof that a local control works.
