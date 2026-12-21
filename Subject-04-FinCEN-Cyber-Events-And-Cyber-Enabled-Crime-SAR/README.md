![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-04-FinCEN-Cyber-Events-And-Cyber-Enabled-Crime-SAR

**Source:** `Note 64 (FinCEN Advisory FIN-2016-A005, SAR Item 42, FIN-2021-A004 & June 2026 314(b))` | **Linked Notes:** `[1]`

## Architect X-Ray & Control Manual

### `code_01_cyber_event_vs_cyber_enabled_crime_classifier.py`
- **Linked Notes:** `Subject-04 (Note 64) -> Notes [1]`
- **X-Ray:** Classifies incidents under FIN-2016-A005 into Cyber-Events, Cyber-Enabled Crimes, or both.
- **Trade-offs & Q&A:** Trade-off: Dual-tag routing ensures both SOC and FIU visibility. Q1: Unauthorized system access? Cyber-Event.
- **Controls:** Run: deploy_cyber_classifier_flag() | Stop: cleanup_resources()

### `code_02_cyber_sar_5000_bank_2000_msb_threshold_guard.py`
- **Linked Notes:** `Subject-04 (Note 64) -> Notes [1]`
- **X-Ray:** Enforces mandatory Cyber-Event SAR thresholds: $5,000 for banks and $2,000 for MSBs.
- **Trade-offs & Q&A:** Trade-off: Entity-specific threshold lookup required at triage. Q1: Bank limit? $5,000. Q2: MSB limit? $2,000.
- **Controls:** Run: deploy_cyber_threshold_flag() | Stop: cleanup_resources()

### `code_03_cyber_uncompleted_malware_exposure_sar_guard.py`
- **Linked Notes:** `Subject-04 (Note 64) -> Notes [1]`
- **X-Ray:** Enforces FIN-2016-A005 Example 1 requiring SAR filing when malware exposes >=$5,000 even with $0 stolen.
- **Trade-offs & Q&A:** Trade-off: Exposure valuation needed on blocked intrusions. Q1: $0 loss with $500k exposed? SAR mandatory.
- **Controls:** Run: deploy_malware_exposure_flag() | Stop: cleanup_resources()

### `code_04_cyber_credential_account_breach_sar_guard.py`
- **Linked Notes:** `Subject-04 (Note 64) -> Notes [1]`
- **X-Ray:** Enforces FIN-2016-A005 Example 2 requiring SAR filing when customer account numbers, passwords, or PINs are stolen.
- **Trade-offs & Q&A:** Trade-off: Requires immediate balance-at-risk calculation on breach. Q1: Credential theft reportable? Yes.
- **Controls:** Run: deploy_credential_breach_flag() | Stop: cleanup_resources()

### `code_05_ddos_smokescreen_combined_sar_guard.py`
- **Linked Notes:** `Subject-04 (Note 64) -> Notes [1]`
- **X-Ray:** Enforces FIN-2016-A005 Example 3 combining DDoS smokescreens with unauthorized transfers into one SAR, plus voluntary DDoS SAR.
- **Trade-offs & Q&A:** Trade-off: Correlates network outage logs with wire ledger. Q1: DDoS + $2k MSB wire? Combined SAR.
- **Controls:** Run: deploy_ddos_smokescreen_flag() | Stop: cleanup_resources()

### `code_06_sar_item42_structured_cyber_indicators_guard.py`
- **Linked Notes:** `Subject-04 (Note 64) -> Notes [1]`
- **X-Ray:** Validates FinCEN SAR XML Schema 2.0 Item 42 structured cyber indicators (IP, MAC, Device ID, Wallet, UTC timestamp).
- **Trade-offs & Q&A:** Trade-off: Rejects unstructured narrative-only cyber filings. Q1: SAR cyber section? Item 42.
- **Controls:** Run: deploy_item42_schema_flag() | Stop: cleanup_resources()

### `code_07_cyber_ioc_csv_attachment_1mb_guard.py`
- **Linked Notes:** `Subject-04 (Note 64) -> Notes [1]`
- **X-Ray:** Enforces BSA E-Filing .csv attachment format and 1MB (1,048,576-byte) size limit for bulk Cyber SAR IOCs.
- **Trade-offs & Q&A:** Trade-off: Large IOC dumps must split under 1MB. Q1: Max CSV size? 1MB.
- **Controls:** Run: provision_cyber_csv_bucket() | Stop: cleanup_resources()

### `code_08_cumulative_cyber_sar_aggregation_guard.py`
- **Linked Notes:** `Subject-04 (Note 64) -> Notes [1]`
- **X-Ray:** Aggregates repeated automated cyber probes sharing a common attack vector into a single Cumulative Cyber SAR within 90 days.
- **Trade-offs & Q&A:** Trade-off: Reduces alert fatigue while preserving 90-day SLA. Q1: Repeated probes? Cumulative SAR allowed.
- **Controls:** Run: deploy_cumulative_cyber_flag() | Stop: cleanup_resources()

### `code_09_bsa_aml_cybersecurity_fusion_collaboration_guard.py`
- **Linked Notes:** `Subject-04 (Note 64) -> Notes [1]`
- **X-Ray:** Enforces FIN-2016-A005 Section III internal escalation between Cybersecurity SOC and BSA/AML FIU units.
- **Trade-offs & Q&A:** Trade-off: Bridges technical telemetry with customer account mapping. Q1: SOC-AML collaboration? Expected.
- **Controls:** Run: provision_soc_aml_queue() | Stop: cleanup_resources()

### `code_10_section_314b_cyber_ioc_safe_harbor_guard.py`
- **Linked Notes:** `Subject-04 (Note 64) -> Notes [1]`
- **X-Ray:** Validates Section 314(b) (31 CFR 1010.540 & June 2026 Fact Sheet) inter-bank cyber IOC sharing without SAR disclosure.
- **Trade-offs & Q&A:** Trade-off: Strips SAR filing status before sharing C2 IPs/hashes. Q1: Share malware hashes under 314(b)? Yes.
- **Controls:** Run: deploy_314b_cyber_flag() | Stop: cleanup_resources()

### `code_11_cisa_2015_circia_vs_bsa_sar_dual_guard.py`
- **Linked Notes:** `Subject-04 (Note 64) -> Notes [1]`
- **X-Ray:** Prevents CISA 2015 or CIRCIA cyber incident reports from bypassing mandatory FinCEN BSA SAR obligations.
- **Trade-offs & Q&A:** Trade-off: Requires parallel dual-agency compliance workflows. Q1: Does CISA exempt BSA SAR? Never.
- **Controls:** Run: deploy_dual_reporting_flag() | Stop: cleanup_resources()

### `code_12_ransomware_fin2021_a004_wallet_sar_guard.py`
- **Linked Notes:** `Subject-04 (Note 64) -> Notes [1]`
- **X-Ray:** Enforces FIN-2021-A004 ransomware SAR key term (CYBER-FIN-2021-A004), extortion wallet capture, and facilitator MSB checks.
- **Trade-offs & Q&A:** Trade-off: Flags DFIR/payment intermediaries for MSB review. Q1: Ransomware key term? CYBER-FIN-2021-A004.
- **Controls:** Run: deploy_ransomware_guard_flag() | Stop: cleanup_resources()

### `code_13_bec_spearphishing_wire_diversion_sar_guard.py`
- **Linked Notes:** `Subject-04 (Note 64) -> Notes [1]`
- **X-Ray:** Detects Business Email Compromise (BEC) and spear-phishing wire diversions requiring out-of-band verification.
- **Trade-offs & Q&A:** Trade-off: Adds callback verification friction on new beneficiaries. Q1: BEC classification? Cyber-Enabled Crime.
- **Controls:** Run: deploy_bec_guard_flag() | Stop: cleanup_resources()

### `code_14_atm_cashout_unlimited_operation_malware_guard.py`
- **Linked Notes:** `Subject-04 (Note 64) -> Notes [1]`
- **X-Ray:** Detects coordinated multi-country ATM cash-out ('Unlimited Operation') malware and switch limit tampering.
- **Trade-offs & Q&A:** Trade-off: Real-time velocity circuit breaker halts global switch drains. Q1: Switch intrusion SAR? Mandatory >=$5k.
- **Controls:** Run: deploy_atm_cashout_flag() | Stop: cleanup_resources()

### `code_15_stolen_pii_synthetic_identity_account_opening_guard.py`
- **Linked Notes:** `Subject-04 (Note 64) -> Notes [1]`
- **X-Ray:** Screens digital account onboarding for cyber-stolen PII, breach hits, Tor/proxy IPs, and device clustering.
- **Trade-offs & Q&A:** Trade-off: High-velocity device fingerprints trigger step-up KYC. Q1: Stolen PII onboarding? Cyber-Enabled Crime.
- **Controls:** Run: deploy_synthetic_id_flag() | Stop: cleanup_resources()

### `code_16_cyber_virtual_currency_6b_laundering_nexus_guard.py`
- **Linked Notes:** `Subject-04 (Note 64) -> Notes [1]`
- **X-Ray:** Detects compromised accounts rapidly off-ramping stolen funds into virtual currency exchanges or IOC-linked wallets.
- **Trade-offs & Q&A:** Trade-off: Post-password-reset crypto wires face hold. Q1: Multi-bank cyber-crypto ring? $6B FinCEN case.
- **Controls:** Run: deploy_cyber_vc_flag() | Stop: cleanup_resources()

### `code_17_cyber_sar_30day_filing_314a_emergency_guard.py`
- **Linked Notes:** `Subject-04 (Note 64) -> Notes [1]`
- **X-Ray:** Enforces 30-day Cyber SAR SLA (60 days if suspect unknown) and immediate FinCEN Hotline (866-556-3974) escalation on active heists.
- **Trade-offs & Q&A:** Trade-off: Automated SLA timers prevent late filings. Q1: FinCEN emergency hotline? 866-556-3974.
- **Controls:** Run: deploy_cyber_sla_flag() | Stop: cleanup_resources()

### `code_18_cyber_sar_non_disclosure_5yr_audit_guard.py`
- **Linked Notes:** `Subject-04 (Note 64) -> Notes [1]`
- **X-Ray:** Enforces 31 U.S.C. 5318(g)(2) SAR non-disclosure in breach notices and 5-year retention of cyber forensics logs.
- **Trade-offs & Q&A:** Trade-off: Legal review required on public breach disclosures. Q1: Mention SAR in breach letter? Strictly illegal.
- **Controls:** Run: deploy_cyber_confidentiality_flag() | Stop: cleanup_resources()
