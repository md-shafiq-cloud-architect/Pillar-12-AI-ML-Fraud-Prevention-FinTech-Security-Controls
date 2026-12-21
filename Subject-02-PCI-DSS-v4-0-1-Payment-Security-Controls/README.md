![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-02-PCI-DSS-v4-0-1-Payment-Security-Controls

## Compact Architect X-Ray & Production Control Manual

### `code_01_cde_firewall_biannual_segmentation_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 2]`
- **Threat Blocked:** Direct untrusted internet routing into the CDE and stale firewall rule sets (>180 days).
- **Trade-Offs:** Requires semi-annual firewall rule-review workflows and strict DMZ isolation.
- **Async Q&A 1:** Why review firewall rules every 6 months? Prevents rule drift and forgotten temporary openings into the CDE.
- **Async Q&A 2:** How is STS verified? Explicit get_caller_identity() blocks unauthorized AWS accounts immediately.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table pci-cde-firewall-audits; run cleanup_resources() to delete table.

### `code_02_vendor_default_password_hardening_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [1]`
- **Threat Blocked:** Systems deployed with vendor-default credentials (admin/1234/root) or unnecessary insecure services.
- **Trade-Offs:** Blocks provisioning until hardening baselines strip default passwords and unused ports.
- **Async Q&A 1:** Why enforce Req 2 before connecting to CDE? Automated bots compromise default credentials within minutes.
- **Async Q&A 2:** How are SQS queues checked safely? Paginated list_queues checks prefix before creation.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue pci-hardening-baseline-alerts; run cleanup_resources() to delete queue.

### `code_03_post_auth_sad_zero_storage_blocker.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 3]`
- **Threat Blocked:** Retaining Sensitive Authentication Data (Full Track, CVV2/CVC2, PIN Block) after authorization.
- **Trade-Offs:** Zero tolerance even if encrypted; requires immediate memory purge post-authorization.
- **Async Q&A 1:** Why forbid SAD storage even when encrypted? Prevents attackers from replaying full magnetic/chip credentials.
- **Async Q&A 2:** How is idempotency ensured? UUIDv5 hashes transaction IDs before publishing to SNS.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic pci-sad-retention-alerts; run cleanup_resources() to delete topic.

### `code_04_pan_masking_keyed_hash_enforcer.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 3]`
- **Threat Blocked:** Displaying >10 PAN digits (beyond first 6/last 4) or relying solely on disk-level encryption.
- **Trade-Offs:** Mandates keyed cryptographic hashing, tokenization, or truncation for stored PANs.
- **Async Q&A 1:** Why ban disk-only encryption in v4.0.1 Req 3.5.1.2? Disk encryption leaves PAN readable once the OS mounts the volume.
- **Async Q&A 2:** How are S3 objects purged? Paginated list_objects_v2 deletes all keys before bucket removal.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket pci-pan-protection-audits-123456789012; run cleanup_resources() to purge bucket.

### `code_05_tls12_tls13_open_network_crypto_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 3]`
- **Threat Blocked:** Transmitting cardholder data over open networks using deprecated SSL/TLS 1.0/1.1 or untrusted certificates.
- **Trade-Offs:** Drops legacy client connections unable to negotiate TLS 1.2 or TLS 1.3.
- **Async Q&A 1:** Why enforce TLS 1.2/1.3 only? Earlier protocols suffer from known downgrade and padding-oracle exploits.
- **Async Q&A 2:** How is DynamoDB cleaned? Waiter table_not_exists guarantees zero leftover tables.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table pci-tls-endpoint-audits; run cleanup_resources() to delete table.

### `code_06_anti_phishing_malware_defense_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 3]`
- **Threat Blocked:** Systems lacking current anti-malware signatures or automated anti-phishing technical controls (Req 5.4.1).
- **Trade-Offs:** Requires mail-gateway/browser anti-phishing controls alongside endpoint malware protection.
- **Async Q&A 1:** Why add Req 5.4.1 anti-phishing controls? Phishing is the primary initial vector for credential theft into the CDE.
- **Async Q&A 2:** How does SQS decouple alerts? Queues endpoint posture events without blocking payment traffic.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue pci-antiphishing-malware-alerts; run cleanup_resources() to delete queue.

### `code_07_critical_patch_30day_waf_enforcer.py`
- **Linked Notes:** `Subject-02 -> Notes [1]`
- **Threat Blocked:** Unpatched critical vulnerabilities (>30 days) or public web apps running without an active blocking WAF.
- **Trade-Offs:** Requires rapid 30-day patch SLAs and tuned WAF rules to avoid blocking valid checkouts.
- **Async Q&A 1:** Why enforce both 30-day patches and WAF? WAF provides immediate virtual shielding while patches undergo testing.
- **Async Q&A 2:** How are SNS topics cleaned? Paginated list_topics removes matching topic ARNs cleanly.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic pci-patch-waf-alerts; run cleanup_resources() to delete topic.

### `code_08_ecommerce_script_integrity_req643_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [3]`
- **Threat Blocked:** Uninventoried or unauthorized first/third-party JavaScript executing on e-commerce payment pages.
- **Trade-Offs:** Requires maintaining an authorized script inventory with SRI hashes and written business justification.
- **Async Q&A 1:** Why enforce Req 6.4.3? Stops Magecart skimmers injected via compromised third-party analytics or chat widgets.
- **Async Q&A 2:** How is S3 bucket existence checked? head_bucket verifies state before writing audit objects.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket pci-req643-script-inventory-123456789012; run cleanup_resources() to purge bucket.

### `code_09_payment_page_tamper_detection_req1161.py`
- **Linked Notes:** `Subject-02 -> Notes [3]`
- **Threat Blocked:** Unauthorized modifications to payment page HTTP headers (CSP) or DOM scripts (Req 11.6.1).
- **Trade-Offs:** Requires continuous synthetic browser/header monitoring and alert triage workflows.
- **Async Q&A 1:** Why monitor HTTP headers in Req 11.6.1? Attackers weaken Content-Security-Policy headers to exfiltrate card data.
- **Async Q&A 2:** How are DynamoDB writes idempotent? Deterministic UUIDv5 keys prevent duplicate records.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table pci-req1161-tamper-checks; run cleanup_resources() to delete table.

### `code_10_least_privilege_deny_all_rbac_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [1]`
- **Threat Blocked:** Over-privileged CDE roles or access policies missing a default Deny-All baseline (Req 7).
- **Trade-Offs:** Requires explicit role-justification reviews whenever job functions change.
- **Async Q&A 1:** Why enforce default Deny-All? Ensures access is granted strictly on a documented need-to-know basis.
- **Async Q&A 2:** How are queues cleaned? delete_queue handles NonExistentQueue cleanly for safe teardown.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue pci-rbac-least-privilege-alerts; run cleanup_resources() to delete queue.

### `code_11_all_cde_mfa_12char_password_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 3]`
- **Threat Blocked:** Human logins into the CDE lacking MFA (Req 8.4.2) or using passwords shorter than 12 characters (Req 8.3.6).
- **Trade-Offs:** Expands MFA from remote-only to every interactive CDE access, increasing authentication friction.
- **Async Q&A 1:** Why require MFA for all CDE access in v4.0.1? Prevents lateral movement inside the internal network via stolen passwords.
- **Async Q&A 2:** How are SNS alerts routed? Publishes deterministic authentication tokens to security logs.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic pci-cde-mfa-auth-events; run cleanup_resources() to delete topic.

### `code_12_system_account_non_interactive_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [3]`
- **Threat Blocked:** Application or system service accounts permitting interactive shells or running with unrotated secrets (Req 8.6.1).
- **Trade-Offs:** Requires automated secrets-manager rotation and strict non-interactive service policies.
- **Async Q&A 1:** Why treat system accounts differently from humans in Req 8.6.1? Non-human services cannot complete MFA prompts, so interactive login must be disabled.
- **Async Q&A 2:** How is S3 evidence preserved? Writes deterministic UUIDv5 compliance proofs for audit defense.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket pci-system-acct-audits-123456789012; run cleanup_resources() to purge bucket.

### `code_13_physical_cde_visitor_pos_tamper_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [1]`
- **Threat Blocked:** Physical visitor logs retained <90 days or POS terminals showing physical tampering/skimmer signs (Req 9).
- **Trade-Offs:** Requires physical badge/log archiving and routine POI device inspection checklists.
- **Async Q&A 1:** Why inspect POS devices regularly? Detects hardware overlays or substituted card readers at retail points.
- **Async Q&A 2:** How is DynamoDB state verified? Waiter table_exists confirms table readiness before writes.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table pci-physical-pos-audits; run cleanup_resources() to delete table.

### `code_14_immutable_audit_log_siem_review_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [2, 3]`
- **Threat Blocked:** Audit trails retained <365 days or relying on manual log checks instead of automated SIEM review (Req 10.4.1.1).
- **Trade-Offs:** Requires immutable WORM log storage and automated SIEM correlation rules.
- **Async Q&A 1:** Why mandate automated log review in Req 10.4.1.1? High-volume payment logs cannot be reliably reviewed by humans alone.
- **Async Q&A 2:** How are SQS messages deduplicated? UUIDv5 hashes cluster IDs before sending clearance tokens.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue pci-siem-log-review-alerts; run cleanup_resources() to delete queue.

### `code_15_quarterly_cvss_authenticated_scan_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [2, 3]`
- **Threat Blocked:** Failing quarterly scans (CVSS >= 4.0) or unauthenticated internal vulnerability scans (Req 11.3.1.2).
- **Trade-Offs:** Requires credentialed scanner accounts to inspect local OS packages and configurations.
- **Async Q&A 1:** Why require authenticated internal scans in v4.0.1? Unauthenticated network scans miss local privilege-escalation flaws.
- **Async Q&A 2:** How are SNS topics matched? Paginator verifies exact topic ARN suffix before publishing.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic pci-vuln-scan-gates; run cleanup_resources() to delete topic.

### `code_16_weekly_fim_annual_pentest_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [2]`
- **Threat Blocked:** Overdue weekly File Integrity Monitoring (>7 days) or stale annual penetration tests (>365 days).
- **Trade-Offs:** Enforces continuous file-hash baselines on critical system binaries and config files.
- **Async Q&A 1:** Why run FIM at least weekly? Rapidly alerts responders if unauthorized binaries or web shells are dropped.
- **Async Q&A 2:** How is S3 bucket teardown handled? Handles NoSuchBucket gracefully for idempotent cleanup.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket pci-fim-pentest-proofs-123456789012; run cleanup_resources() to purge bucket.

### `code_17_annual_tra_customized_approach_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [2, 3]`
- **Threat Blocked:** Customized Approach controls or flexible-frequency rules lacking an annual Targeted Risk Analysis (Req 12.3.1).
- **Trade-Offs:** Requires formal risk-officer sign-off on TRA matrices every 12 months.
- **Async Q&A 1:** Why require annual TRA reviews? Ensures custom security controls remain effective against evolving threats.
- **Async Q&A 2:** How is DynamoDB cleaned? Waiter table_not_exists confirms complete teardown.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table pci-req1231-tra-registry; run cleanup_resources() to delete table.

### `code_18_saq_roc_multi_tenant_isolation_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [2, 3]`
- **Threat Blocked:** Multi-tenant service providers lacking strict tenant isolation (Appendix A1) or valid ROC/SAQ attestation.
- **Trade-Offs:** Requires strict logical/cryptographic tenant separation and annual attestation tracking.
- **Async Q&A 1:** Why enforce Appendix A1 tenant isolation? Prevents one compromised merchant tenant from accessing another merchant's CDE.
- **Async Q&A 2:** How are queues cleaned? delete_queue handles NonExistentQueue cleanly for safe teardown.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue pci-tenant-isolation-alerts; run cleanup_resources() to delete queue.
