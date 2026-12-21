![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-05-FATF-New-Technologies-AI-ML-PETs-Governance

**Source:** `Note 61 (FATF New Technologies for AML/CFT & 2024–2026 XAI/Rec 16 Updates)` | **Linked Notes:** `[1]`

## Architect X-Ray & Control Manual

### `code_01_fatf_ai_ml_aml_transaction_scoring_guard.py`
- **Linked Notes:** `Subject-05 (Note 61) -> Notes [1]`
- **X-Ray:** Enforces calibrated AI/ML transaction risk scoring with human-in-the-loop escalation to cut false positives.
- **Trade-offs & Q&A:** Trade-off: Uncalibrated ML weights blocked from production. Q1: AI AML benefit? Fewer false positives.
- **Controls:** Run: deploy_ai_scoring_flag() | Stop: cleanup_resources()

### `code_02_fatf_nlp_unstructured_adverse_media_guard.py`
- **Linked Notes:** `Subject-05 (Note 61) -> Notes [1]`
- **X-Ray:** Applies FATF NLP adverse media screening with mandatory entity disambiguation to avoid name-collision noise.
- **Trade-offs & Q&A:** Trade-off: Requires entity resolution before alerting. Q1: NLP AML use case? Unstructured media/SAR text.
- **Controls:** Run: deploy_nlp_screening_flag() | Stop: cleanup_resources()

### `code_03_fatf_dlt_blockchain_analytics_trace_guard.py`
- **Linked Notes:** `Subject-05 (Note 61) -> Notes [1]`
- **X-Ray:** Enforces DLT/blockchain analytics provenance checks and Recommendation 15 Travel Rule synchronization.
- **Trade-offs & Q&A:** Trade-off: Blocks mixer-proximate wallets automatically. Q1: DLT advantage? Immutable audit trail.
- **Controls:** Run: deploy_dlt_analytics_flag() | Stop: cleanup_resources()

### `code_04_fatf_api_secure_data_exchange_governance_guard.py`
- **Linked Notes:** `Subject-05 (Note 61) -> Notes [1]`
- **X-Ray:** Enforces mTLS, schema validation, and audit logging on RegTech AML/KYC API integrations.
- **Trade-offs & Q&A:** Trade-off: Rejects legacy unencrypted API endpoints. Q1: API benefit? Real-time KYC/AML interoperability.
- **Controls:** Run: deploy_api_governance_flag() | Stop: cleanup_resources()

### `code_05_fatf_digital_identity_assurance_liveness_guard.py`
- **Linked Notes:** `Subject-05 (Note 61) -> Notes [1]`
- **X-Ray:** Enforces FATF Digital Identity guidance (IAL2/IAL3) and biometric liveness checks against Deepfake KYC.
- **Trade-offs & Q&A:** Trade-off: High-assurance liveness adds onboarding friction. Q1: Deepfake defense? Liveness detection.
- **Controls:** Run: deploy_digital_id_flag() | Stop: cleanup_resources()

### `code_06_fatf_pets_homomorphic_zkp_federated_guard.py`
- **Linked Notes:** `Subject-05 (Note 61) -> Notes [1]`
- **X-Ray:** Validates Privacy-Enhancing Technologies (Homomorphic Encryption, ZKP, Federated Learning) without raw PII exposure.
- **Trade-offs & Q&A:** Trade-off: Cryptographic overhead vs cross-bank privacy. Q1: PETs examples? HE, ZKP, Federated Learning.
- **Controls:** Run: deploy_pets_governance_flag() | Stop: cleanup_resources()

### `code_07_fatf_explainable_ai_xai_blackbox_audit_guard.py`
- **Linked Notes:** `Subject-05 (Note 61) -> Notes [1]`
- **X-Ray:** Blocks opaque black-box AI models by requiring top-3 feature attributions and human-readable rationales.
- **Trade-offs & Q&A:** Trade-off: Restricts unexplainable deep ensembles. Q1: Why XAI? Regulators require decision transparency.
- **Controls:** Run: deploy_xai_guard_flag() | Stop: cleanup_resources()

### `code_08_fatf_data_quality_completeness_pipeline_guard.py`
- **Linked Notes:** `Subject-05 (Note 61) -> Notes [1]`
- **X-Ray:** Enforces >=98% data completeness and schema standardization to prevent garbage-in garbage-out ML failures.
- **Trade-offs & Q&A:** Trade-off: Halts training pipelines on fragmented silos. Q1: Core ML obstacle? Poor data quality.
- **Controls:** Run: deploy_data_quality_flag() | Stop: cleanup_resources()

### `code_09_fatf_algorithmic_bias_financial_exclusion_guard.py`
- **Linked Notes:** `Subject-05 (Note 61) -> Notes [1]`
- **X-Ray:** Audits ML fairness and blocks protected proxy features to prevent unintended financial exclusion.
- **Trade-offs & Q&A:** Trade-off: Regular disparate-impact re-certification needed. Q1: Bias consequence? Unjust de-risking.
- **Controls:** Run: deploy_bias_audit_flag() | Stop: cleanup_resources()

### `code_10_fatf_overfitting_concept_drift_monitoring_guard.py`
- **Linked Notes:** `Subject-05 (Note 61) -> Notes [1]`
- **X-Ray:** Monitors train-vs-live AUC gap (<=0.08) and enforces 90-day retraining against emerging laundering typologies.
- **Trade-offs & Q&A:** Trade-off: Scheduled retraining compute cost. Q1: Overfitting risk? Missing novel laundering patterns.
- **Controls:** Run: deploy_drift_guard_flag() | Stop: cleanup_resources()

### `code_11_fatf_privacy_data_protection_minimization_guard.py`
- **Linked Notes:** `Subject-05 (Note 61) -> Notes [1]`
- **X-Ray:** Enforces PII pseudonymization, legal gateways, and purpose limitation in collaborative AML analytics.
- **Trade-offs & Q&A:** Trade-off: Balances GDPR/privacy laws with AML intelligence. Q1: Key tension? Data privacy vs sharing.
- **Controls:** Run: deploy_privacy_guard_flag() | Stop: cleanup_resources()

### `code_12_fatf_regtech_vendor_due_diligence_guard.py`
- **Linked Notes:** `Subject-05 (Note 61) -> Notes [1]`
- **X-Ray:** Enforces third-party RegTech SOC2 vetting and exit plans while keeping legal AML accountability on the institution.
- **Trade-offs & Q&A:** Trade-off: Vendor outsourcing never transfers legal liability. Q1: Who is liable if RegTech fails? The bank.
- **Controls:** Run: deploy_regtech_vendor_flag() | Stop: cleanup_resources()

### `code_13_fatf_suptech_machine_readable_reporting_guard.py`
- **Linked Notes:** `Subject-05 (Note 61) -> Notes [1]`
- **X-Ray:** Validates signed machine-readable (JSON/XML/XBRL) regulatory submissions for SupTech supervisory ingestion.
- **Trade-offs & Q&A:** Trade-off: Eliminates manual PDF filings. Q1: SupTech goal? Automated supervisory risk detection.
- **Controls:** Run: deploy_suptech_flag() | Stop: cleanup_resources()

### `code_14_fatf_rec10_ongoing_cdd_behavioral_baseline_guard.py`
- **Linked Notes:** `Subject-05 (Note 61) -> Notes [1]`
- **X-Ray:** Enforces FATF Recommendation 10 UBO verification and trigger-event CDD reviews on >=4x behavioral spikes.
- **Trade-offs & Q&A:** Trade-off: Dynamic CDD replaces static periodic reviews. Q1: Rec 10 focus? Customer due diligence.
- **Controls:** Run: deploy_rec10_cdd_flag() | Stop: cleanup_resources()

### `code_15_fatf_rec11_immutable_recordkeeping_5yr_guard.py`
- **Linked Notes:** `Subject-05 (Note 61) -> Notes [1]`
- **X-Ray:** Enforces FATF Recommendation 11 tamper-evident 5-year digital recordkeeping and rapid authority retrieval.
- **Trade-offs & Q&A:** Trade-off: Immutable S3 versioning storage cost. Q1: Rec 11 retention period? At least 5 years.
- **Controls:** Run: provision_rec11_vault_bucket() | Stop: cleanup_resources()

### `code_16_fatf_rec15_new_tech_risk_assessment_vasp_guard.py`
- **Linked Notes:** `Subject-05 (Note 61) -> Notes [1]`
- **X-Ray:** Enforces FATF Recommendation 15 pre-launch risk assessments and VASP Travel Rule readiness before rollout.
- **Trade-offs & Q&A:** Trade-off: Gates product launch until mitigations go live. Q1: Rec 15 timing? Before launching new tech.
- **Controls:** Run: deploy_rec15_launch_flag() | Stop: cleanup_resources()

### `code_17_fatf_rec16_iso20022_payment_transparency_guard.py`
- **Linked Notes:** `Subject-05 (Note 61) -> Notes [1]`
- **X-Ray:** Enforces updated FATF Recommendation 16 structured ISO 20022 originator and beneficiary verification.
- **Trade-offs & Q&A:** Trade-off: Rejects unstructured cross-border wires. Q1: Rec 16 update? ISO 20022 payment transparency.
- **Controls:** Run: deploy_rec16_flag() | Stop: cleanup_resources()

### `code_18_fatf_rec20_automated_str_fiu_escalation_guard.py`
- **Linked Notes:** `Subject-05 (Note 61) -> Notes [1]`
- **X-Ray:** Enforces FATF Recommendation 20 prompt automated STR filing to FIUs while blocking customer tipping-off.
- **Trade-offs & Q&A:** Trade-off: Strict confidentiality locks on STR workflows. Q1: Rec 20 duty? Prompt STR reporting to FIU.
- **Controls:** Run: provision_rec20_str_queue() | Stop: cleanup_resources()
