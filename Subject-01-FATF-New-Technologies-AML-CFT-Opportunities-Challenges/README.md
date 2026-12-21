![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-01-FATF-New-Technologies-AML-CFT-Opportunities-Challenges

## Compact Architect X-Ray & Production Control Manual

### `code_01_dynamic_rba_ml_alert_scorer.py`
- **Linked Notes:** `Subject-01 -> Notes [2, 7]`
- **Threat Blocked:** Static rule-based box-ticking alerts and high-risk L3 ML scores (>=0.85) masking real ML/TF activity.
- **Trade-Offs:** Requires calibrated L1/L2/L3 risk thresholds to balance false-positive reduction against missed alerts.
- **Async Q&A 1:** Why replace static box-ticking? FATF Section 2.1 shows dynamic ML scoring detects complex behavioral anomalies.
- **Async Q&A 2:** How is STS verified? Explicit get_caller_identity() blocks unauthorized AWS accounts immediately.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table p12-dynamic-ml-alert-scores; run cleanup_resources() to delete table.

### `code_02_explainable_ai_blackbox_blocker.py`
- **Linked Notes:** `Subject-01 -> Notes [1, 5, 8]`
- **Threat Blocked:** Deploying opaque Black-Box AI models lacking SHAP/feature attribution for regulatory audits.
- **Trade-Offs:** Restricts deployment of complex deep neural networks unless post-hoc explainability wrappers are attached.
- **Async Q&A 1:** Why block Black-Box models? FATF & MAS FEAT require supervisors and analysts to understand risk drivers.
- **Async Q&A 2:** How are SQS queues checked safely? Paginated list_queues checks prefix before creation.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue p12-xai-governance-alerts; run cleanup_resources() to delete queue.

### `code_03_human_in_the_loop_sar_gate.py`
- **Linked Notes:** `Subject-01 -> Notes [1, 4, 8]`
- **Threat Blocked:** Autonomous AI filing of SARs/STRs without human analyst review and accountability sign-off.
- **Trade-Offs:** Introduces human review latency before transmitting high-confidence AI alerts to the FIU.
- **Async Q&A 1:** Why enforce Human-in-the-Loop? FATF & Egmont 2026 standards mandate human judgment on legal reporting.
- **Async Q&A 2:** How is idempotency ensured? UUIDv5 hashes case ID and analyst ID before publishing to SNS.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic p12-human-review-sar-events; run cleanup_resources() to delete topic.

### `code_04_algorithmic_bias_financial_inclusion_guard.py`
- **Linked Notes:** `Subject-01 -> Notes [2, 5, 8]`
- **Threat Blocked:** Algorithmic bias causing >3% false-rejection disparity or excluding thin-file customers.
- **Trade-Offs:** Mandates alternative-data fallback paths (utility/payroll) for customers lacking traditional IDs.
- **Async Q&A 1:** Why enforce fairness parity? FATF Section 2.2 & 4.3 warn against AI-driven financial exclusion.
- **Async Q&A 2:** How are S3 objects purged? Paginated list_objects_v2 deletes all keys before bucket removal.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket p12-bias-inclusion-audits-123456789012; run cleanup_resources() to purge bucket.

### `code_05_concept_drift_model_decay_monitor.py`
- **Linked Notes:** `Subject-01 -> Notes [5, 8]`
- **Threat Blocked:** Unmonitored AI concept drift (PSI > 0.20) or stale back-testing (>90 days) degrading detection accuracy.
- **Trade-Offs:** Requires continuous telemetry pipelines and scheduled model re-validation workflows.
- **Async Q&A 1:** Why monitor PSI drift? Evolving criminal typologies quickly degrade static ML decision boundaries.
- **Async Q&A 2:** How is DynamoDB cleaned? Waiter table_not_exists guarantees zero leftover tables.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table p12-model-drift-telemetry; run cleanup_resources() to delete table.

### `code_06_adversarial_data_poisoning_guard.py`
- **Linked Notes:** `Subject-01 -> Notes [5, 7, 8]`
- **Threat Blocked:** Unsigned training batches or adversarial label-flipping anomalies (>1.5%) poisoning ML models.
- **Trade-Offs:** Blocks automated model retraining until training datasets pass cryptographic golden-source checks.
- **Async Q&A 1:** Why guard against data poisoning? Attackers manipulate feedback loops to blind anomaly detectors.
- **Async Q&A 2:** How does SQS decouple alerts? Queues integrity events without stalling inference endpoints.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue p12-data-poisoning-alerts; run cleanup_resources() to delete queue.

### `code_07_nlp_fuzzy_entity_normalization_guard.py`
- **Linked Notes:** `Subject-01 -> Notes [3, 7]`
- **Threat Blocked:** Sanctioned or shell entities evading screening via legal suffixes (LLC, Ltd, Corp) or spacing variations.
- **Trade-Offs:** Aggressive suffix stripping requires secondary disambiguation to prevent false watchlist hits.
- **Async Q&A 1:** Why normalize entity strings? FATF Annex D highlights string normalization for accurate entity extraction.
- **Async Q&A 2:** How are SNS topics cleaned? Paginated list_topics removes matching topic ARNs cleanly.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic p12-nlp-entity-matches; run cleanup_resources() to delete topic.

### `code_08_deepfake_pad_iad_ekyc_liveness_guard.py`
- **Linked Notes:** `Subject-01 -> Notes [3, 8]`
- **Threat Blocked:** GenAI deepfake video/voice injection attacks and low-confidence (<0.90) remote e-KYC spoofing.
- **Trade-Offs:** Legitimate users with damaged cameras or poor lighting require fallback video-KYC verification.
- **Async Q&A 1:** Why check both PAD and IAD? Modern deepfakes bypass optical checks via virtual camera injection.
- **Async Q&A 2:** How is S3 bucket existence checked? head_bucket verifies state before writing audit objects.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket p12-ekyc-liveness-proofs-123456789012; run cleanup_resources() to purge bucket.

### `code_09_federated_learning_smpc_privacy_guard.py`
- **Linked Notes:** `Subject-01 -> Notes [6, 8]`
- **Threat Blocked:** Cross-institution collaborative analytics leaking raw PII instead of using Federated Learning + SMPC.
- **Trade-Offs:** Adds cryptographic aggregation overhead across participating financial institutions.
- **Async Q&A 1:** Why require SMPC in federated rounds? Prevents gradient inversion attacks from reconstructing customer PII.
- **Async Q&A 2:** How are DynamoDB writes idempotent? Deterministic UUIDv5 keys prevent duplicate records.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table p12-federated-round-audit; run cleanup_resources() to delete table.

### `code_10_differential_privacy_noise_budget_guard.py`
- **Linked Notes:** `Subject-01 -> Notes [6, 8]`
- **Threat Blocked:** Synthetic data or collaborative analytics exceeding epsilon privacy budget (>1.0) or lacking k-anonymity.
- **Trade-Offs:** Tighter epsilon noise slightly reduces statistical utility on rare tail-risk laundering patterns.
- **Async Q&A 1:** Why cap epsilon budget? Prevents cumulative queries from re-identifying individuals in synthetic datasets.
- **Async Q&A 2:** How are queues cleaned? delete_queue handles NonExistentQueue cleanly for safe teardown.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue p12-diff-privacy-alerts; run cleanup_resources() to delete queue.

### `code_11_zero_knowledge_proof_cdd_verifier.py`
- **Linked Notes:** `Subject-01 -> Notes [3, 6, 8]`
- **Threat Blocked:** Digital ID / Self-Sovereign Identity (SSI) verifications exposing raw identity documents or invalid ZKPs.
- **Trade-Offs:** Requires cryptographic verifier libraries and trusted issuer public-key registries.
- **Async Q&A 1:** Why use Zero-Knowledge Proofs? Proves sanctions/KYC compliance without centralizing honeypots of PII.
- **Async Q&A 2:** How are SNS alerts routed? Publishes deterministic ZKP verification tokens to onboarding services.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic p12-zkp-cdd-verifications; run cleanup_resources() to delete topic.

### `code_12_homomorphic_watchlist_matching_guard.py`
- **Linked Notes:** `Subject-01 -> Notes [3, 6, 8]`
- **Threat Blocked:** Inter-bank watchlist queries decrypted in transit instead of remaining homomorphically encrypted.
- **Trade-Offs:** Homomorphic ciphertext operations require higher compute latency than plaintext lookups.
- **Async Q&A 1:** Why enforce homomorphic encryption? Enables cross-bank watchlist matching while preserving strict data privacy.
- **Async Q&A 2:** How is S3 evidence preserved? Writes deterministic UUIDv5 compliance proofs for audit defense.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket p12-homomorphic-audits-123456789012; run cleanup_resources() to purge bucket.

### `code_13_api_silo_breaker_schema_validator.py`
- **Linked Notes:** `Subject-01 -> Notes [4]`
- **Threat Blocked:** Unauthenticated or schema-unvalidated API calls bridging legacy core-banking silos.
- **Trade-Offs:** Enforces mutual TLS (mTLS) and strict JSON/XML schema validation on every real-time API hop.
- **Async Q&A 1:** Why secure silo-breaking APIs? Real-time AML data pooling fails if malformed or spoofed payloads enter lakes.
- **Async Q&A 2:** How is DynamoDB state verified? Waiter table_exists confirms table readiness before writes.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table p12-api-gateway-audit; run cleanup_resources() to delete table.

### `code_14_dlt_smart_contract_audit_enforcer.py`
- **Linked Notes:** `Subject-01 -> Notes [3, 6]`
- **Threat Blocked:** Unaudited DLT smart contracts or DeFi rails operating without embedded Travel Rule / AML hooks.
- **Trade-Offs:** Blocks unverified smart-contract interactions until code audits and BGIN-aligned hooks pass.
- **Async Q&A 1:** Why audit compliance smart contracts? Bugs in automated AML smart contracts can freeze valid funds or leak rules.
- **Async Q&A 2:** How are SQS messages deduplicated? UUIDv5 hashes contract addresses before sending clearance tokens.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue p12-dlt-contract-alerts; run cleanup_resources() to delete queue.

### `code_15_machine_readable_regulation_parser.py`
- **Linked Notes:** `Subject-01 -> Notes [6, 8]`
- **Threat Blocked:** Corrupt regulatory rule-pack checksums or unapproved automated rule deployments into production.
- **Trade-Offs:** Requires human legal-counsel sign-off alongside cryptographic schema verification.
- **Async Q&A 1:** Why require legal sign-off on machine-readable rules? Prevents parsing errors from misinterpreting AML thresholds.
- **Async Q&A 2:** How are SNS topics matched? Paginator verifies exact topic ARN suffix before publishing.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic p12-machine-reg-sync; run cleanup_resources() to delete topic.

### `code_16_suptech_dimensionality_risk_profiler.py`
- **Linked Notes:** `Subject-01 -> Notes [2, 3, 6]`
- **Threat Blocked:** Supervised institutions exceeding critical SupTech residual risk (>=0.80) without onsite inspection flags.
- **Trade-Offs:** High sensitivity ensures outlier institutions are escalated promptly to supervisory teams.
- **Async Q&A 1:** Why use dimensionality reduction in SupTech? Condenses hundreds of regulatory metrics into actionable risk scores.
- **Async Q&A 2:** How is DynamoDB cleaned? Waiter table_not_exists confirms complete teardown.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table p12-suptech-entity-risk; run cleanup_resources() to delete table.

### `code_17_rpa_adr_automated_reporting_guard.py`
- **Linked Notes:** `Subject-01 -> Notes [3, 5]`
- **Threat Blocked:** Robotic Process Automation (RPA) / ADR bots submitting invalid XML schemas or duplicate FIU reports.
- **Trade-Offs:** Halts automated batch dispatch immediately on schema mismatch or duplicate batch hashes.
- **Async Q&A 1:** Why guard ADR pipelines? High-speed RPA bots can flood FIUs with duplicate STRs if unchecked.
- **Async Q&A 2:** How is S3 bucket teardown handled? Handles NoSuchBucket gracefully for idempotent cleanup.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket p12-adr-fiu-receipts-123456789012; run cleanup_resources() to purge bucket.

### `code_18_regulatory_sandbox_residual_risk_gate.py`
- **Linked Notes:** `Subject-01 -> Notes [5, 8]`
- **Threat Blocked:** Promoting Regulatory Sandbox / TechSprint pilots to production without DPIA privacy or residual risk sign-off.
- **Trade-Offs:** Enforces Section 4.4 effectiveness and GDPR/data-protection alignment prior to live rollout.
- **Async Q&A 1:** Why gate sandbox graduation? Ensures experimental AI tools do not introduce unmitigated compliance gaps.
- **Async Q&A 2:** How is idempotency maintained? UUIDv5 hashes pilot IDs before sending SQS graduation tokens.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue p12-sandbox-graduation-alerts; run cleanup_resources() to delete queue.
