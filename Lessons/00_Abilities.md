# What you can do at the end

These are the 13 abilities the course aims at. They come from the first jobs of its three role tracks: SOC analyst, IT or systems administrator with security, GRC analyst.

Each ability names the one Mission or capstone that proves it, or says "none yet". Work counts as proof only if its page leaves the steps that matter to you. A page that prints every command is practice, not proof.

One of the 13 has no proof yet, and the page says why. Nobody but you checks most of this work, and some jobs ask for experience that no course can give. So this page promises no job. It tells you what you can honestly say you have done.

Some tracks leave out a Mission that proves an ability. Each ability says so, and then the Mission is extra work for you.

## At a glance

| Ability | Proof |
|---|---|
| Work tickets and hand them over | [Mission 0](00_IT_support_fundamentals/99_Mission.md), tasks 1 to 11 |
| Find the fault alone | [Capstone 7](../Capstones/07_Unscripted_Range.md) |
| Run a Linux server safely | [Mission 3](03_Linux_fundamentals/99_Mission.md), tasks 3 to 8 |
| Run Windows PCs and a domain safely | none yet |
| Control network traffic | [Mission 6](06_Network_defenses/99_Mission.md), tasks 3 to 5 and 8 |
| Give and remove access | [Mission 10](10_Identity_and_access/99_Mission.md), tasks 1 to 3 |
| Triage an alert queue | [Mission 14](14_Logging_SIEM_and_security_operations/99_Mission.md), tasks 5 and 7 |
| Write and measure a detection | [Mission 15](15_Detection_engineering/99_Mission.md), tasks 3 to 6 |
| Investigate an incident | [Mission 16](16_Incident_response/99_Mission.md), tasks 10 to 13 |
| Get weaknesses fixed | [Mission 18](18_Vulnerability_management/99_Mission.md), tasks 2 to 6 |
| Plan how services come back | [Mission 13](13_Security_architecture_and_resilience/99_Mission.md), tasks 4 to 6 and 8 |
| Judge a risk and say what to do | [Mission 27](27_Governance_risk_and_compliance/99_Mission.md), tasks 2 to 8 |
| Automate a repeated job | [Mission 8](08_Scripting_automation_and_version_control/99_Mission.md), tasks 3 to 9 |

Capstones 1 to 6 are not named as proof, because each one packs work from finished lessons and Missions and asks for no new work.

## Work tickets and hand them over

You can take a request, decide how urgent it is, and leave notes the next person can act on without asking you.

**Needed for:** SOC analyst, IT or systems administrator with security, GRC analyst

**Proof:** [Mission 0](00_IT_support_fundamentals/99_Mission.md), tasks 1 to 11. You sort eight tickets, set the order, and write a full ticket, a handover note and your reasons. No wording is given.

**What it does not show:** The page prints the answers to seed 0, so only a queue made with another seed counts. The findings are handed to you, so this shows judgment and writing, not searching. The script checks your decisions. Nobody but you checks the writing.

**Not in the SOC analyst track or the GRC analyst track:** do this Mission as an extra, with the lessons it asks for.

**More practice:** [Mission 1](01_Security_orientation/99_Mission.md), [Mission 14](14_Logging_SIEM_and_security_operations/99_Mission.md), [Mission 28](28_Professional_practice_and_portfolio/99_Mission.md).

**Lessons that build it:**

- Module 0, IT support fundamentals: [0.1](00_IT_support_fundamentals/00-01_help-desk-tickets.md)
- Module 1, Security orientation: [1.6](01_Security_orientation/01-06_technical-writing.md)
- Module 28, Professional practice and portfolio: [28.1](28_Professional_practice_and_portfolio/28-01_runbooks.md)

**Lessons that also help:**

- Module 0, IT support fundamentals: [0.2](00_IT_support_fundamentals/00-02_troubleshooting-method.md), [0.4](00_IT_support_fundamentals/00-04_account-support.md)
- Module 8, Scripting, automation and version control: [8.8](08_Scripting_automation_and_version_control/08-08_documentation.md)
- Module 14, Logging, SIEM and security operations: [14.4](14_Logging_SIEM_and_security_operations/14-04_alert-triage.md)
- Module 16, Incident response: [16.4](16_Incident_response/16-04_incident-communication.md)
- Module 22, Authorized security testing: [22.5](22_Authorized_security_testing/22-05_pentest-reporting.md)

## Find the fault alone

You can take a report such as "the portal is down", find the cause on a running system, fix it, and show that the fix holds.

**Needed for:** IT or systems administrator with security

**Proof:** [Capstone 7](../Capstones/07_Unscripted_Range.md). You get one or two sentences and a running network. Nothing says what is wrong, where to look or which command to use.

**What it does not show:** It asks for the whole course, which is more than the administrator track holds, and it runs only from a release ZIP on Windows with WSL2. You mark yourself. No learner has finished a run yet, so how long it takes and how fairly it reads is not known.

**More practice:** [Mission 0](00_IT_support_fundamentals/99_Mission.md), [Mission 4](04_How_data_moves/99_Mission.md).

**Lessons that build it:**

- Module 0, IT support fundamentals: [0.2](00_IT_support_fundamentals/00-02_troubleshooting-method.md), [0.3](00_IT_support_fundamentals/00-03_pc-hardware-handling.md), [0.6](00_IT_support_fundamentals/00-06_help-desk-network.md)
- Module 2, How computers work: [2.2](02_How_computers_work/02-02_hardware-basics.md)
- Module 5, Core network services: [5.8](05_Core_network_services/05-08_packet-troubleshooting.md)

**Lessons that also help:**

- Module 0, IT support fundamentals: [0.5](00_IT_support_fundamentals/00-05_windows-support-tools.md)
- Module 1, Security orientation: [1.5](01_Security_orientation/01-05_evidence-reasoning.md)
- Module 4, How data moves: [4.1](04_How_data_moves/04-01_network-layers.md), [4.5](04_How_data_moves/04-05_routing-and-nat.md), [4.6](04_How_data_moves/04-06_packet-capture.md), [4.7](04_How_data_moves/04-07_wireshark-depth.md)
- Module 5, Core network services: [5.1](05_Core_network_services/05-01_dns.md), [5.2](05_Core_network_services/05-02_dhcp-icmp-ntp.md)

## Run a Linux server safely

You can set up a Linux service so that it runs with only the rights it needs, and prove that it still works.

**Needed for:** IT or systems administrator with security

**Proof:** [Mission 3](03_Linux_fundamentals/99_Mission.md), tasks 3 to 8. You find what is unsafe about a scheduled job, put your own fix together, apply it, and prove that the job still runs. The page shows the form of the commands. You fill in the names and paths, choose the permissions and set the order.

**What it does not show:** The page lists the commands you will need and the four results the fix must reach, so you do not decide what a good fix is. It is one service on one machine, and updates are not part of it. No Mission makes you keep a server healthy over weeks.

**More practice:** [Mission 2](02_How_computers_work/99_Mission.md), [Mission 5](05_Core_network_services/99_Mission.md), [Mission 18](18_Vulnerability_management/99_Mission.md).

**Lessons that build it:**

- Module 1, Security orientation: [1.7](01_Security_orientation/01-07_practice-lab.md)
- Module 2, How computers work: [2.3](02_How_computers_work/02-03_processes-and-memory.md), [2.4](02_How_computers_work/02-04_kernel-and-syscalls.md), [2.5](02_How_computers_work/02-05_filesystems.md)
- Module 3, Linux fundamentals: [3.1](03_Linux_fundamentals/03-01_linux-shell.md), [3.2](03_Linux_fundamentals/03-02_linux-permissions.md), [3.3](03_Linux_fundamentals/03-03_linux-packages.md), [3.4](03_Linux_fundamentals/03-04_linux-services.md), [3.5](03_Linux_fundamentals/03-05_linux-logging.md), [3.6](03_Linux_fundamentals/03-06_linux-hardening.md), [3.7](03_Linux_fundamentals/03-07_linux-ops.md), [3.8](03_Linux_fundamentals/03-08_linux-system.md)
- Module 5, Core network services: [5.4](05_Core_network_services/05-04_ssh-and-rdp.md)
- Module 9, Cryptography and PKI: [9.4](09_Cryptography_and_PKI/09-04_pki.md), [9.7](09_Cryptography_and_PKI/09-07_data-encryption.md)
- Module 24, Containers and Kubernetes: [24.1](24_Containers_and_Kubernetes/24-01_container-isolation.md), [24.2](24_Containers_and_Kubernetes/24-02_container-hardening.md), [24.3](24_Containers_and_Kubernetes/24-03_kubernetes-basics.md), [24.4](24_Containers_and_Kubernetes/24-04_kubernetes-security.md)

**Lessons that also help:**

- Module 2, How computers work: [2.6](02_How_computers_work/02-06_boot-trust.md)
- Module 9, Cryptography and PKI: [9.5](09_Cryptography_and_PKI/09-05_tls.md)
- Module 18, Vulnerability management: [18.4](18_Vulnerability_management/18-04_patching.md)
- Module 22, Authorized security testing: [22.10](22_Authorized_security_testing/22-10_finding-and-removing-linux-persistence.md), [22.14](22_Authorized_security_testing/22-14_auditing-linux-for-escalation-paths.md)

## Run Windows PCs and a domain safely

You can set up, check and update Windows PCs and a small domain, and give each account only the rights it needs.

**Needed for:** IT or systems administrator with security

**Proof:** none yet. Mission 7 only reads a PC and changes nothing, on purpose, and prints each query. Mission 11 has you build a real domain, but prints every command of that part. No task yet asks you to fix and harden a Windows machine with your own plan.

**More practice:** [Mission 7](07_Windows/99_Mission.md), [Mission 11](11_Enterprise_directories/99_Mission.md), [Mission C](C_Attack_and_defense_pairs/99_Mission.md).

**Lessons that build it:**

- Module 0, IT support fundamentals: [0.5](00_IT_support_fundamentals/00-05_windows-support-tools.md)
- Module 2, How computers work: [2.6](02_How_computers_work/02-06_boot-trust.md)
- Module 5, Core network services: [5.5](05_Core_network_services/05-05_smb-and-ldap.md)
- Module 7, Windows: [7.1](07_Windows/07-01_powershell.md), [7.2](07_Windows/07-02_windows-identity.md), [7.3](07_Windows/07-03_windows-permissions.md), [7.4](07_Windows/07-04_windows-services.md), [7.5](07_Windows/07-05_windows-logging.md), [7.6](07_Windows/07-06_endpoint-protection.md), [7.7](07_Windows/07-07_windows-baselines.md)
- Module 11, Enterprise directories: [11.1](11_Enterprise_directories/11-01_active-directory.md), [11.2](11_Enterprise_directories/11-02_group-policy.md), [11.3](11_Enterprise_directories/11-03_kerberos.md), [11.5](11_Enterprise_directories/11-05_ad-trusts-and-adcs.md), [11.7](11_Enterprise_directories/11-07_ad-attacks.md)
- Module 25, Data, email and endpoint security: [25.5](25_Data_email_and_endpoint_security/25-05_endpoint-management.md)
- Elective C, Attack and defense pairs: [C.9](C_Attack_and_defense_pairs/C-09_closing-name-fallback-and-ntlm-relay.md), [C.10](C_Attack_and_defense_pairs/C-10_laps-and-administrative-tiers.md), [C.11](C_Attack_and_defense_pairs/C-11_attack-paths-in-directory-acls.md), [C.12](C_Attack_and_defense_pairs/C-12_replication-rights-and-the-krbtgt-key.md), [C.13](C_Attack_and_defense_pairs/C-13_certificate-templates-and-esc1.md), [C.14](C_Attack_and_defense_pairs/C-14_group-policy-rights-and-managed-passwords.md), [C.15](C_Attack_and_defense_pairs/C-15_delegation-settings-and-the-tickets-they-leave.md), [C.16](C_Attack_and_defense_pairs/C-16_dsrm-and-lsa-packages-on-a-domain-controller.md)

**Lessons that also help:**

- Module 9, Cryptography and PKI: [9.7](09_Cryptography_and_PKI/09-07_data-encryption.md)
- Module 11, Enterprise directories: [11.4](11_Enterprise_directories/11-04_service-accounts.md), [11.6](11_Enterprise_directories/11-06_entra-id.md)
- Module 14, Logging, SIEM and security operations: [14.9](14_Logging_SIEM_and_security_operations/14-09_how-an-edr-sees-windows.md), [14.10](14_Logging_SIEM_and_security_operations/14-10_protecting-the-sensor.md)
- Module 22, Authorized security testing: [22.16](22_Authorized_security_testing/22-16_auditing-windows-for-escalation-paths.md)
- Elective C, Attack and defense pairs: [C.1](C_Attack_and_defense_pairs/C-01_persistence-with-scheduled-tasks.md), [C.3](C_Attack_and_defense_pairs/C-03_credential-dumping-from-lsass.md)

## Control network traffic

You can turn a written policy into firewall rules, and prove that the allowed traffic works and the rest is blocked.

**Needed for:** SOC analyst, IT or systems administrator with security

**Proof:** [Mission 6](06_Network_defenses/99_Mission.md), tasks 3 to 5 and 8. You write a firewall rule for each line of the policy, fix your rules until every test passes, and then add a change request. The page shows the parts of a rule with example values, not the rules.

**What it does not show:** The policy and the test script are given, so you do not decide which traffic a network needs. Reading captured traffic is taught and practiced, but the Missions that use it print the capture commands.

**Not in the SOC analyst track:** do this Mission as an extra, with the lessons it asks for.

**More practice:** [Mission 4](04_How_data_moves/99_Mission.md), [Mission 5](05_Core_network_services/99_Mission.md), [Mission B](B_Specialist_environments/99_Mission.md).

**Lessons that build it:**

- Module 4, How data moves: [4.1](04_How_data_moves/04-01_network-layers.md), [4.2](04_How_data_moves/04-02_ip-addressing.md), [4.3](04_How_data_moves/04-03_switching.md), [4.4](04_How_data_moves/04-04_tcp-udp.md), [4.5](04_How_data_moves/04-05_routing-and-nat.md), [4.6](04_How_data_moves/04-06_packet-capture.md), [4.7](04_How_data_moves/04-07_wireshark-depth.md)
- Module 5, Core network services: [5.1](05_Core_network_services/05-01_dns.md), [5.2](05_Core_network_services/05-02_dhcp-icmp-ntp.md), [5.3](05_Core_network_services/05-03_http.md), [5.7](05_Core_network_services/05-07_service-identification.md)
- Module 6, Network defenses: [6.1](06_Network_defenses/06-01_firewalls.md), [6.2](06_Network_defenses/06-02_proxies.md), [6.3](06_Network_defenses/06-03_vpns.md), [6.4](06_Network_defenses/06-04_wireless-security.md), [6.5](06_Network_defenses/06-05_zero-trust.md), [6.6](06_Network_defenses/06-06_ids-ips.md), [6.7](06_Network_defenses/06-07_anonymity-networks.md)
- Module 9, Cryptography and PKI: [9.5](09_Cryptography_and_PKI/09-05_tls.md)
- Module 13, Security architecture and resilience: [13.2](13_Security_architecture_and_resilience/13-02_trust-zones.md)
- Module 22, Authorized security testing: [22.19](22_Authorized_security_testing/22-19_raw-packets-and-scapy.md)
- Module 23, Cloud security: [23.2](23_Cloud_security/23-02_cloud-networking.md)

**Lessons that also help:**

- Module 0, IT support fundamentals: [0.6](00_IT_support_fundamentals/00-06_help-desk-network.md)
- Module 5, Core network services: [5.4](05_Core_network_services/05-04_ssh-and-rdp.md), [5.5](05_Core_network_services/05-05_smb-and-ldap.md), [5.6](05_Core_network_services/05-06_email-protocols.md), [5.8](05_Core_network_services/05-08_packet-troubleshooting.md)
- Module 9, Cryptography and PKI: [9.4](09_Cryptography_and_PKI/09-04_pki.md)
- Module 17, Digital forensics: [17.8](17_Digital_forensics/17-08_capture-security.md)
- Module 22, Authorized security testing: [22.15](22_Authorized_security_testing/22-15_ssh-forwarding-and-what-a-defender-sees.md), [22.17](22_Authorized_security_testing/22-17_arp-conflicts-and-what-a-defender-sees.md)
- Module 25, Data, email and endpoint security: [25.3](25_Data_email_and_endpoint_security/25-03_spf-dkim-dmarc.md)
- Module 26, Malware analysis: [26.12](26_Malware_analysis/26-12_network-signatures-from-malware-findings.md)
- Elective B, Specialist environments: [B.1](B_Specialist_environments/B-01_ot-ics.md)
- Elective C, Attack and defense pairs: [C.5](C_Attack_and_defense_pairs/C-05_data-staging-and-exfiltration.md), [C.6](C_Attack_and_defense_pairs/C-06_command-and-control-beaconing-over-dns.md), [C.7](C_Attack_and_defense_pairs/C-07_lateral-movement-with-remote-services.md), [C.9](C_Attack_and_defense_pairs/C-09_closing-name-fallback-and-ntlm-relay.md)

## Give and remove access

You can find each place a person still has access, remove it when they leave, and leave everyone else working.

**Needed for:** IT or systems administrator with security, GRC analyst

**Proof:** [Mission 10](10_Identity_and_access/99_Mission.md), tasks 1 to 3. You list what the person who left can still use and what must survive, then write the offboarding yourself. The page gives one sample line of code.

**What it does not show:** The page names all six kinds of access to look for. A real leaver has more, and nobody hands you the list. The accounts are a made-up file, not a live directory, and you only remove access, you do not set any up.

**Not in the IT or systems administrator with security track or the GRC analyst track:** do this Mission as an extra, with the lessons it asks for.

**More practice:** [Mission 11](11_Enterprise_directories/99_Mission.md).

**Lessons that build it:**

- Module 0, IT support fundamentals: [0.4](00_IT_support_fundamentals/00-04_account-support.md)
- Module 9, Cryptography and PKI: [9.2](09_Cryptography_and_PKI/09-02_encryption.md), [9.6](09_Cryptography_and_PKI/09-06_key-management.md)
- Module 10, Identity and access: [10.1](10_Identity_and_access/10-01_aaa.md), [10.2](10_Identity_and_access/10-02_authentication.md), [10.3](10_Identity_and_access/10-03_sessions.md), [10.4](10_Identity_and_access/10-04_authorization.md), [10.5](10_Identity_and_access/10-05_sso.md), [10.6](10_Identity_and_access/10-06_tokens.md), [10.7](10_Identity_and_access/10-07_privileged-access.md), [10.8](10_Identity_and_access/10-08_identity-lifecycle.md)
- Module 11, Enterprise directories: [11.4](11_Enterprise_directories/11-04_service-accounts.md), [11.6](11_Enterprise_directories/11-06_entra-id.md)
- Module 23, Cloud security: [23.3](23_Cloud_security/23-03_cloud-iam.md)
- Module 25, Data, email and endpoint security: [25.2](25_Data_email_and_endpoint_security/25-02_database-and-dlp.md)
- Elective A, AI security: [A.4](A_AI_security/A-04_ai-agents.md)

**Lessons that also help:**

- Module 3, Linux fundamentals: [3.2](03_Linux_fundamentals/03-02_linux-permissions.md)
- Module 7, Windows: [7.2](07_Windows/07-02_windows-identity.md), [7.3](07_Windows/07-03_windows-permissions.md)
- Module 9, Cryptography and PKI: [9.1](09_Cryptography_and_PKI/09-01_hashing.md), [9.3](09_Cryptography_and_PKI/09-03_signatures.md)
- Module 11, Enterprise directories: [11.1](11_Enterprise_directories/11-01_active-directory.md), [11.3](11_Enterprise_directories/11-03_kerberos.md), [11.5](11_Enterprise_directories/11-05_ad-trusts-and-adcs.md)
- Module 12, Threats, attacks and threat modeling: [12.3](12_Threats_attacks_and_threat_modeling/12-03_session-theft.md), [12.4](12_Threats_attacks_and_threat_modeling/12-04_insider-threats.md)
- Module 13, Security architecture and resilience: [13.3](13_Security_architecture_and_resilience/13-03_third-party-integrations.md)
- Module 20, Secure development and supply chain: [20.5](20_Secure_development_and_supply_chain/20-05_secrets-in-code.md)
- Module 21, Web and API security: [21.3](21_Web_and_API_security/21-03_broken-access-control.md), [21.16](21_Web_and_API_security/21-16_oauth-flaws-and-subdomain-takeover.md), [21.17](21_Web_and_API_security/21-17_saml-and-jwt-signature-flaws.md)
- Module 22, Authorized security testing: [22.13](22_Authorized_security_testing/22-13_password-strength-on-your-own-hashes.md)
- Module 23, Cloud security: [23.4](23_Cloud_security/23-04_cloud-storage.md)
- Module 24, Containers and Kubernetes: [24.3](24_Containers_and_Kubernetes/24-03_kubernetes-basics.md)
- Elective C, Attack and defense pairs: [C.4](C_Attack_and_defense_pairs/C-04_kerberoasting-end-to-end.md), [C.8](C_Attack_and_defense_pairs/C-08_session-replay-past-mfa.md), [C.10](C_Attack_and_defense_pairs/C-10_laps-and-administrative-tiers.md), [C.11](C_Attack_and_defense_pairs/C-11_attack-paths-in-directory-acls.md), [C.12](C_Attack_and_defense_pairs/C-12_replication-rights-and-the-krbtgt-key.md), [C.13](C_Attack_and_defense_pairs/C-13_certificate-templates-and-esc1.md), [C.14](C_Attack_and_defense_pairs/C-14_group-policy-rights-and-managed-passwords.md), [C.15](C_Attack_and_defense_pairs/C-15_delegation-settings-and-the-tickets-they-leave.md), [C.16](C_Attack_and_defense_pairs/C-16_dsrm-and-lsa-packages-on-a-domain-controller.md), [C.17](C_Attack_and_defense_pairs/C-17_microsoft-365-mailbox-takeover-from-the-logs.md)

## Triage an alert queue

You can work through a queue of alerts, decide which are real, and pass those on with the evidence that proves it.

**Needed for:** SOC analyst

**Proof:** [Mission 14](14_Logging_SIEM_and_security_operations/99_Mission.md), tasks 5 and 7. The page prints the playbook: for each rule, what to check and which verdict follows. You find the evidence in the logs, the asset list and the change calendar, apply the playbook to each alert, and write the handoff.

**What it does not show:** You do not decide how to judge an alert that the playbook does not cover. It is six alerts from made-up logs. Counting events and checking the log sources (tasks 2 and 3) are printed.

**More practice:** [Mission 16](16_Incident_response/99_Mission.md).

**Lessons that build it:**

- Module 5, Core network services: [5.6](05_Core_network_services/05-06_email-protocols.md)
- Module 12, Threats, attacks and threat modeling: [12.1](12_Threats_attacks_and_threat_modeling/12-01_phishing.md), [12.2](12_Threats_attacks_and_threat_modeling/12-02_credential-attacks.md)
- Module 14, Logging, SIEM and security operations: [14.1](14_Logging_SIEM_and_security_operations/14-01_log-sources.md), [14.2](14_Logging_SIEM_and_security_operations/14-02_log-pipeline.md), [14.3](14_Logging_SIEM_and_security_operations/14-03_siem-and-edr.md), [14.4](14_Logging_SIEM_and_security_operations/14-04_alert-triage.md), [14.5](14_Logging_SIEM_and_security_operations/14-05_phishing-analysis.md), [14.6](14_Logging_SIEM_and_security_operations/14-06_soar.md), [14.8](14_Logging_SIEM_and_security_operations/14-08_wazuh-response.md)
- Module 23, Cloud security: [23.5](23_Cloud_security/23-05_cloud-logging.md)
- Module 25, Data, email and endpoint security: [25.3](25_Data_email_and_endpoint_security/25-03_spf-dkim-dmarc.md)
- Elective A, AI security: [A.6](A_AI_security/A-06_ai-in-security-operations.md)

**Lessons that also help:**

- Module 6, Network defenses: [6.6](06_Network_defenses/06-06_ids-ips.md)
- Module 12, Threats, attacks and threat modeling: [12.5](12_Threats_attacks_and_threat_modeling/12-05_malware-types.md)
- Module 14, Logging, SIEM and security operations: [14.7](14_Logging_SIEM_and_security_operations/14-07_wazuh-depth.md)
- Module 15, Detection engineering: [15.1](15_Detection_engineering/15-01_event-search.md)
- Module 19, Threat intelligence and hunting: [19.2](19_Threat_intelligence_and_hunting/19-02_iocs-and-osint.md)
- Module 25, Data, email and endpoint security: [25.4](25_Data_email_and_endpoint_security/25-04_mailbox-risks.md)

## Write and measure a detection

You can write a rule that catches an attack, measure how often it is wrong, and say what it will miss.

**Needed for:** SOC analyst

**Proof:** [Mission 15](15_Detection_engineering/99_Mission.md), tasks 3 to 6. You trace the break-in, choose every value of the rule, and write down its blind spots. The page starts you on a rule that fails. The check then tries yours on a week you have not seen.

**What it does not show:** You choose values for a ready rule form, so the logic of the rule is given. The queries that find the bursts (task 2) are printed.

**More practice:** [Mission 19](19_Threat_intelligence_and_hunting/99_Mission.md), [Mission C](C_Attack_and_defense_pairs/99_Mission.md).

**Lessons that build it:**

- Module 12, Threats, attacks and threat modeling: [12.7](12_Threats_attacks_and_threat_modeling/12-07_attack-frameworks.md)
- Module 14, Logging, SIEM and security operations: [14.7](14_Logging_SIEM_and_security_operations/14-07_wazuh-depth.md), [14.9](14_Logging_SIEM_and_security_operations/14-09_how-an-edr-sees-windows.md), [14.10](14_Logging_SIEM_and_security_operations/14-10_protecting-the-sensor.md)
- Module 15, Detection engineering: [15.1](15_Detection_engineering/15-01_event-search.md), [15.2](15_Detection_engineering/15-02_baselines.md), [15.3](15_Detection_engineering/15-03_precision-and-recall.md), [15.4](15_Detection_engineering/15-04_sigma-and-yara.md), [15.5](15_Detection_engineering/15-05_adversary-emulation.md), [15.6](15_Detection_engineering/15-06_detection-as-code.md)
- Module 19, Threat intelligence and hunting: [19.1](19_Threat_intelligence_and_hunting/19-01_threat-intelligence.md), [19.2](19_Threat_intelligence_and_hunting/19-02_iocs-and-osint.md), [19.3](19_Threat_intelligence_and_hunting/19-03_threat-hunting.md), [19.4](19_Threat_intelligence_and_hunting/19-04_hunt-to-detection.md)
- Module 22, Authorized security testing: [22.15](22_Authorized_security_testing/22-15_ssh-forwarding-and-what-a-defender-sees.md), [22.17](22_Authorized_security_testing/22-17_arp-conflicts-and-what-a-defender-sees.md)
- Module 26, Malware analysis: [26.7](26_Malware_analysis/26-07_report-to-detection.md), [26.12](26_Malware_analysis/26-12_network-signatures-from-malware-findings.md)
- Elective C, Attack and defense pairs: [C.1](C_Attack_and_defense_pairs/C-01_persistence-with-scheduled-tasks.md), [C.2](C_Attack_and_defense_pairs/C-02_ransomware-precursors-inhibiting-recovery.md), [C.3](C_Attack_and_defense_pairs/C-03_credential-dumping-from-lsass.md), [C.4](C_Attack_and_defense_pairs/C-04_kerberoasting-end-to-end.md), [C.5](C_Attack_and_defense_pairs/C-05_data-staging-and-exfiltration.md), [C.6](C_Attack_and_defense_pairs/C-06_command-and-control-beaconing-over-dns.md), [C.7](C_Attack_and_defense_pairs/C-07_lateral-movement-with-remote-services.md), [C.8](C_Attack_and_defense_pairs/C-08_session-replay-past-mfa.md)

**Lessons that also help:**

- Module 6, Network defenses: [6.7](06_Network_defenses/06-07_anonymity-networks.md)
- Module 12, Threats, attacks and threat modeling: [12.2](12_Threats_attacks_and_threat_modeling/12-02_credential-attacks.md)
- Module 14, Logging, SIEM and security operations: [14.8](14_Logging_SIEM_and_security_operations/14-08_wazuh-response.md)
- Module 22, Authorized security testing: [22.9](22_Authorized_security_testing/22-09_detecting-and-removing-meterpreter.md), [22.18](22_Authorized_security_testing/22-18_python-sockets-and-what-a-defender-sees.md), [22.21](22_Authorized_security_testing/22-21_red-team-operations.md)
- Module 26, Malware analysis: [26.3](26_Malware_analysis/26-03_malware-behaviors.md)
- Elective B, Specialist environments: [B.6](B_Specialist_environments/B-06_fab-security.md)

## Investigate an incident

You can rebuild what an intruder did from the logs, keep facts apart from guesses, and say what to do first.

**Needed for:** SOC analyst

**Proof:** [Mission 16](16_Incident_response/99_Mission.md), tasks 10 to 13. In Part 2 you work from three recorded attacks on a real lab PC. You say what the events show, what is in scope and what is not, and mark each line of the timeline as seen or inferred. You decide what to contain first, and write a two-page report.

**What it does not show:** The page names the event IDs and fields to look at, prints the query that starts the timeline, and works out the clock difference for you. So it does not show that you would know where to look. You score the report yourself against a rubric. Part 2 needs the Wazuh lab from Lesson 14.3, or its no-VM route.

**More practice:** [Mission 17](17_Digital_forensics/99_Mission.md), [Mission 19](19_Threat_intelligence_and_hunting/99_Mission.md), [Mission 25](25_Data_email_and_endpoint_security/99_Mission.md), [Mission 26](26_Malware_analysis/99_Mission.md).

**Lessons that build it:**

- Module 1, Security orientation: [1.5](01_Security_orientation/01-05_evidence-reasoning.md)
- Module 2, How computers work: [2.1](02_How_computers_work/02-01_data-representation.md)
- Module 9, Cryptography and PKI: [9.1](09_Cryptography_and_PKI/09-01_hashing.md)
- Module 12, Threats, attacks and threat modeling: [12.3](12_Threats_attacks_and_threat_modeling/12-03_session-theft.md), [12.5](12_Threats_attacks_and_threat_modeling/12-05_malware-types.md), [12.6](12_Threats_attacks_and_threat_modeling/12-06_attack-progression.md)
- Module 16, Incident response: [16.1](16_Incident_response/16-01_ir-preparation.md), [16.2](16_Incident_response/16-02_incident-scoping.md), [16.3](16_Incident_response/16-03_containment.md), [16.4](16_Incident_response/16-04_incident-communication.md), [16.5](16_Incident_response/16-05_eradication.md), [16.6](16_Incident_response/16-06_post-incident.md)
- Module 17, Digital forensics: [17.1](17_Digital_forensics/17-01_evidence-handling.md), [17.2](17_Digital_forensics/17-02_acquisition.md), [17.3](17_Digital_forensics/17-03_filesystem-artifacts.md), [17.4](17_Digital_forensics/17-04_windows-artifacts.md), [17.5](17_Digital_forensics/17-05_memory-forensics.md), [17.6](17_Digital_forensics/17-06_network-forensics.md), [17.7](17_Digital_forensics/17-07_evidence-correlation.md), [17.8](17_Digital_forensics/17-08_capture-security.md)
- Module 22, Authorized security testing: [22.9](22_Authorized_security_testing/22-09_detecting-and-removing-meterpreter.md), [22.10](22_Authorized_security_testing/22-10_finding-and-removing-linux-persistence.md)
- Module 23, Cloud security: [23.7](23_Cloud_security/23-07_cloud-ir.md)
- Module 25, Data, email and endpoint security: [25.4](25_Data_email_and_endpoint_security/25-04_mailbox-risks.md)
- Module 26, Malware analysis: [26.1](26_Malware_analysis/26-01_sample-handling.md), [26.2](26_Malware_analysis/26-02_pe-and-elf.md), [26.3](26_Malware_analysis/26-03_malware-behaviors.md), [26.4](26_Malware_analysis/26-04_assembly.md), [26.5](26_Malware_analysis/26-05_malware-apis.md), [26.6](26_Malware_analysis/26-06_reverse-engineering-tools.md), [26.8](26_Malware_analysis/26-08_dynamic-analysis-on-windows.md), [26.9](26_Malware_analysis/26-09_debugging-and-unpacking-on-windows.md), [26.10](26_Malware_analysis/26-10_reading-compiled-code-in-ghidra.md), [26.11](26_Malware_analysis/26-11_anti-analysis-shellcode-and-the-kernel.md)
- Elective C, Attack and defense pairs: [C.17](C_Attack_and_defense_pairs/C-17_microsoft-365-mailbox-takeover-from-the-logs.md)

**Lessons that also help:**

- Module 2, How computers work: [2.3](02_How_computers_work/02-03_processes-and-memory.md), [2.5](02_How_computers_work/02-05_filesystems.md)
- Module 3, Linux fundamentals: [3.5](03_Linux_fundamentals/03-05_linux-logging.md)
- Module 7, Windows: [7.4](07_Windows/07-04_windows-services.md), [7.5](07_Windows/07-05_windows-logging.md)
- Module 8, Scripting, automation and version control: [8.3](08_Scripting_automation_and_version_control/08-03_data-formats.md)
- Module 12, Threats, attacks and threat modeling: [12.7](12_Threats_attacks_and_threat_modeling/12-07_attack-frameworks.md)
- Module 14, Logging, SIEM and security operations: [14.1](14_Logging_SIEM_and_security_operations/14-01_log-sources.md)
- Module 19, Threat intelligence and hunting: [19.3](19_Threat_intelligence_and_hunting/19-03_threat-hunting.md)

## Get weaknesses fixed

You can put known weaknesses in order of urgency, install a fix safely, and check that it worked.

**Needed for:** IT or systems administrator with security, GRC analyst

**Proof:** [Mission 18](18_Vulnerability_management/99_Mission.md), tasks 2 to 6. With a seed of your own, you decide what an attacker can reach, which protections count, the order of the findings, whether the fix may go to production and whether a finding may be closed.

**What it does not show:** The three findings are given and made up, so it does not show that you can find a weakness yourself. Many lessons teach that, and Missions 21 and 22 of the whole course practice it. The policy gives the rules for the order, and the install and test commands are printed. Part 2 scans and patches your own lab machine, with every command printed.

**Not in the IT or systems administrator with security track:** do this Mission as an extra, with the lessons it asks for.

**More practice:** [Mission 9](09_Cryptography_and_PKI/99_Mission.md), [Mission 20](20_Secure_development_and_supply_chain/99_Mission.md), [Mission 21](21_Web_and_API_security/99_Mission.md), [Mission 22](22_Authorized_security_testing/99_Mission.md), [Mission 24](24_Containers_and_Kubernetes/99_Mission.md).

**Lessons that build it:**

- Module 1, Security orientation: [1.4](01_Security_orientation/01-04_law-and-ethics.md)
- Module 8, Scripting, automation and version control: [8.11](08_Scripting_automation_and_version_control/08-11_django-app.md)
- Module 9, Cryptography and PKI: [9.3](09_Cryptography_and_PKI/09-03_signatures.md)
- Module 18, Vulnerability management: [18.1](18_Vulnerability_management/18-01_asset-inventory.md), [18.2](18_Vulnerability_management/18-02_vulnerability-scanning.md), [18.3](18_Vulnerability_management/18-03_cve-and-cvss.md), [18.4](18_Vulnerability_management/18-04_patching.md), [18.5](18_Vulnerability_management/18-05_remediation-closure.md), [18.6](18_Vulnerability_management/18-06_vulnerability-wave-casebook.md)
- Module 20, Secure development and supply chain: [20.1](20_Secure_development_and_supply_chain/20-01_secure-sdlc.md), [20.2](20_Secure_development_and_supply_chain/20-02_memory-safety.md), [20.3](20_Secure_development_and_supply_chain/20-03_sast-dast-sca.md), [20.4](20_Secure_development_and_supply_chain/20-04_sbom.md), [20.5](20_Secure_development_and_supply_chain/20-05_secrets-in-code.md), [20.6](20_Secure_development_and_supply_chain/20-06_build-integrity.md), [20.7](20_Secure_development_and_supply_chain/20-07_safe-releases.md), [20.8](20_Secure_development_and_supply_chain/20-08_fuzzing-and-symbolic-execution.md)
- Module 21, Web and API security: [21.1](21_Web_and_API_security/21-01_browser-security.md), [21.2](21_Web_and_API_security/21-02_intercepting-proxy.md), [21.3](21_Web_and_API_security/21-03_broken-access-control.md), [21.4](21_Web_and_API_security/21-04_xss.md), [21.5](21_Web_and_API_security/21-05_csrf-and-ssrf.md), [21.6](21_Web_and_API_security/21-06_file-handling-flaws.md), [21.7](21_Web_and_API_security/21-07_business-logic.md), [21.8](21_Web_and_API_security/21-08_api-design.md), [21.9](21_Web_and_API_security/21-09_web-hardening.md), [21.10](21_Web_and_API_security/21-10_template-and-xml-injection.md), [21.11](21_Web_and_API_security/21-11_inclusion-and-code-injection.md), [21.12](21_Web_and_API_security/21-12_sql-injection-in-depth.md), [21.13](21_Web_and_API_security/21-13_sqlmap-and-nosql-injection.md), [21.14](21_Web_and_API_security/21-14_redirects-framing-and-csrf-bypasses.md), [21.15](21_Web_and_API_security/21-15_cross-origin-reads-cors-jsonp-and-postmessage.md), [21.16](21_Web_and_API_security/21-16_oauth-flaws-and-subdomain-takeover.md), [21.17](21_Web_and_API_security/21-17_saml-and-jwt-signature-flaws.md), [21.18](21_Web_and_API_security/21-18_recon-from-public-sources-and-exposed-files.md), [21.19](21_Web_and_API_security/21-19_content-discovery-and-fuzzing.md)
- Module 22, Authorized security testing: [22.1](22_Authorized_security_testing/22-01_rules-of-engagement.md), [22.2](22_Authorized_security_testing/22-02_recon.md), [22.3](22_Authorized_security_testing/22-03_test-methods.md), [22.4](22_Authorized_security_testing/22-04_exploitation.md), [22.5](22_Authorized_security_testing/22-05_pentest-reporting.md), [22.6](22_Authorized_security_testing/22-06_bug-bounty-and-disclosure.md), [22.7](22_Authorized_security_testing/22-07_metasploit-in-the-lab.md), [22.8](22_Authorized_security_testing/22-08_meterpreter-in-the-lab.md), [22.11](22_Authorized_security_testing/22-11_running-an-authorized-test-end-to-end.md), [22.12](22_Authorized_security_testing/22-12_reading-a-modules-source.md), [22.13](22_Authorized_security_testing/22-13_password-strength-on-your-own-hashes.md), [22.14](22_Authorized_security_testing/22-14_auditing-linux-for-escalation-paths.md), [22.16](22_Authorized_security_testing/22-16_auditing-windows-for-escalation-paths.md), [22.21](22_Authorized_security_testing/22-21_red-team-operations.md)
- Module 23, Cloud security: [23.4](23_Cloud_security/23-04_cloud-storage.md), [23.6](23_Cloud_security/23-06_iac-and-serverless.md)
- Elective A, AI security: [A.2](A_AI_security/A-02_prompt-injection.md)

**Lessons that also help:**

- Module 5, Core network services: [5.7](05_Core_network_services/05-07_service-identification.md)
- Module 8, Scripting, automation and version control: [8.5](08_Scripting_automation_and_version_control/08-05_injection.md)
- Module 11, Enterprise directories: [11.7](11_Enterprise_directories/11-07_ad-attacks.md)
- Module 22, Authorized security testing: [22.20](22_Authorized_security_testing/22-20_python-automation-in-the-lab.md)
- Module 23, Cloud security: [23.5](23_Cloud_security/23-05_cloud-logging.md)
- Module 24, Containers and Kubernetes: [24.2](24_Containers_and_Kubernetes/24-02_container-hardening.md), [24.4](24_Containers_and_Kubernetes/24-04_kubernetes-security.md)
- Elective A, AI security: [A.4](A_AI_security/A-04_ai-agents.md)

## Plan how services come back

You can work out which services come back after a disaster, in what order, how much data is lost, and what to fix first.

**Needed for:** IT or systems administrator with security, GRC analyst

**Proof:** [Mission 13](13_Security_architecture_and_resilience/99_Mission.md), tasks 4 to 6 and 8. You work out the recovery times, choose the fixes within a budget, and write the recovery note for the owner of the data.

**What it does not show:** This is a plan on paper. No Mission yet makes you restore a real system from a backup and time it. The commands that give the restore order and the hours of data lost are printed. The Mission's own score command also prints the recovery times and what each service still lacks, so your working is what shows the skill.

**Not in the IT or systems administrator with security track:** do this Mission as an extra, with the lessons it asks for.

**More practice:** only in the lessons. No other Mission covers it.

**Lessons that build it:**

- Module 13, Security architecture and resilience: [13.4](13_Security_architecture_and_resilience/13-04_availability.md), [13.5](13_Security_architecture_and_resilience/13-05_backups.md)

**Lessons that also help:**

- Module 13, Security architecture and resilience: [13.6](13_Security_architecture_and_resilience/13-06_change-control.md)
- Module 16, Incident response: [16.5](16_Incident_response/16-05_eradication.md)
- Elective B, Specialist environments: [B.4](B_Specialist_environments/B-04_physical-security.md)
- Elective C, Attack and defense pairs: [C.2](C_Attack_and_defense_pairs/C-02_ransomware-precursors-inhibiting-recovery.md)

## Judge a risk and say what to do

You can judge from evidence whether a protection works, say what risk is left, and tell a manager what to decide.

**Needed for:** GRC analyst

**Proof:** [Mission 27](27_Governance_risk_and_compliance/99_Mission.md), tasks 2 to 8. Only the second case counts, the one you make in task 8 with a seed other than 47. There you decide which records can be trusted, work out the numbers and write a one-page memo for people who are not engineers.

**What it does not show:** The page prints the full answer to the first case (seed 47), so that one is practice. The rules for the numbers and the headings of the memo are given. The case is made up. The script checks numbers and form. Whether the memo would convince anyone, only a reader can say.

**More practice:** [Mission 12](12_Threats_attacks_and_threat_modeling/99_Mission.md), [Mission 23](23_Cloud_security/99_Mission.md), [Mission A](A_AI_security/99_Mission.md), [Mission B](B_Specialist_environments/99_Mission.md).

**Lessons that build it:**

- Module 1, Security orientation: [1.1](01_Security_orientation/01-01_cia-and-risk.md), [1.3](01_Security_orientation/01-03_security-controls.md)
- Module 12, Threats, attacks and threat modeling: [12.4](12_Threats_attacks_and_threat_modeling/12-04_insider-threats.md), [12.8](12_Threats_attacks_and_threat_modeling/12-08_threat-modeling.md), [12.9](12_Threats_attacks_and_threat_modeling/12-09_control-design.md), [12.10](12_Threats_attacks_and_threat_modeling/12-10_threat-actors-and-vectors.md)
- Module 13, Security architecture and resilience: [13.1](13_Security_architecture_and_resilience/13-01_security-architecture.md), [13.3](13_Security_architecture_and_resilience/13-03_third-party-integrations.md), [13.6](13_Security_architecture_and_resilience/13-06_change-control.md)
- Module 23, Cloud security: [23.1](23_Cloud_security/23-01_shared-responsibility.md)
- Module 25, Data, email and endpoint security: [25.1](25_Data_email_and_endpoint_security/25-01_data-lifecycle.md)
- Module 27, Governance, risk and compliance: [27.1](27_Governance_risk_and_compliance/27-01_risk-management.md), [27.2](27_Governance_risk_and_compliance/27-02_policies.md), [27.3](27_Governance_risk_and_compliance/27-03_vendor-risk.md), [27.4](27_Governance_risk_and_compliance/27-04_security-frameworks.md), [27.5](27_Governance_risk_and_compliance/27-05_regulations.md), [27.6](27_Governance_risk_and_compliance/27-06_audits.md), [27.7](27_Governance_risk_and_compliance/27-07_defense-compliance.md), [27.8](27_Governance_risk_and_compliance/27-08_security-awareness-programs.md)
- Elective A, AI security: [A.1](A_AI_security/A-01_ai-basics.md), [A.3](A_AI_security/A-03_ai-data-attacks.md), [A.5](A_AI_security/A-05_ai-evaluation.md)
- Elective B, Specialist environments: [B.1](B_Specialist_environments/B-01_ot-ics.md), [B.2](B_Specialist_environments/B-02_iot.md), [B.3](B_Specialist_environments/B-03_mobile-and-macos.md), [B.4](B_Specialist_environments/B-04_physical-security.md), [B.5](B_Specialist_environments/B-05_hardware-attacks.md), [B.6](B_Specialist_environments/B-06_fab-security.md)

**Lessons that also help:**

- Module 1, Security orientation: [1.4](01_Security_orientation/01-04_law-and-ethics.md)
- Module 8, Scripting, automation and version control: [8.10](08_Scripting_automation_and_version_control/08-10_data-charts.md)
- Module 13, Security architecture and resilience: [13.2](13_Security_architecture_and_resilience/13-02_trust-zones.md)
- Module 19, Threat intelligence and hunting: [19.1](19_Threat_intelligence_and_hunting/19-01_threat-intelligence.md)
- Module 25, Data, email and endpoint security: [25.2](25_Data_email_and_endpoint_security/25-02_database-and-dlp.md)

## Automate a repeated job

You can write a small script that takes over a repeated job, test it, and keep it in version control.

**Needed for:** SOC analyst, IT or systems administrator with security

**Proof:** [Mission 8](08_Scripting_automation_and_version_control/99_Mission.md), tasks 3 to 9. You write the log tool, your own tests, a second output format and the daily wrapper from a list of requirements.

**What it does not show:** Part of the tests is supplied. The script checks the report, not how you made it.

**Not in the SOC analyst track or the IT or systems administrator with security track:** do this Mission as an extra, with the lessons it asks for.

**More practice:** [Mission 14](14_Logging_SIEM_and_security_operations/99_Mission.md), [Mission 22](22_Authorized_security_testing/99_Mission.md), [Mission 23](23_Cloud_security/99_Mission.md).

**Lessons that build it:**

- Module 3, Linux fundamentals: [3.9](03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md)
- Module 8, Scripting, automation and version control: [8.1](08_Scripting_automation_and_version_control/08-01_programming-basics.md), [8.2](08_Scripting_automation_and_version_control/08-02_bash-scripting.md), [8.3](08_Scripting_automation_and_version_control/08-03_data-formats.md), [8.4](08_Scripting_automation_and_version_control/08-04_apis.md), [8.5](08_Scripting_automation_and_version_control/08-05_injection.md), [8.6](08_Scripting_automation_and_version_control/08-06_reliable-tools.md), [8.7](08_Scripting_automation_and_version_control/08-07_git.md), [8.8](08_Scripting_automation_and_version_control/08-08_documentation.md), [8.9](08_Scripting_automation_and_version_control/08-09_python-depth.md), [8.10](08_Scripting_automation_and_version_control/08-10_data-charts.md)
- Module 22, Authorized security testing: [22.18](22_Authorized_security_testing/22-18_python-sockets-and-what-a-defender-sees.md), [22.20](22_Authorized_security_testing/22-20_python-automation-in-the-lab.md)

**Lessons that also help:**

- Module 2, How computers work: [2.1](02_How_computers_work/02-01_data-representation.md)
- Module 3, Linux fundamentals: [3.7](03_Linux_fundamentals/03-07_linux-ops.md)
- Module 7, Windows: [7.1](07_Windows/07-01_powershell.md)
- Module 8, Scripting, automation and version control: [8.11](08_Scripting_automation_and_version_control/08-11_django-app.md)
- Module 14, Logging, SIEM and security operations: [14.6](14_Logging_SIEM_and_security_operations/14-06_soar.md)
- Module 15, Detection engineering: [15.6](15_Detection_engineering/15-06_detection-as-code.md)
- Module 22, Authorized security testing: [22.19](22_Authorized_security_testing/22-19_raw-packets-and-scapy.md)
- Module 23, Cloud security: [23.6](23_Cloud_security/23-06_iac-and-serverless.md)

## Lessons about your own path

These lessons are about your study, your portfolio and your job search. They build none of the abilities above directly.

- Module 1, Security orientation: [1.2](01_Security_orientation/01-02_careers.md)
- Module 28, Professional practice and portfolio: [28.2](28_Professional_practice_and_portfolio/28-02_continuous-learning.md), [28.3](28_Professional_practice_and_portfolio/28-03_portfolio.md), [28.4](28_Professional_practice_and_portfolio/28-04_self-assessment.md), [28.5](28_Professional_practice_and_portfolio/28-05_job-search.md)

[Back to the course map](00_Course_map.md)
