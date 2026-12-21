![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-03-NIST-SP-800-63-Digital-Identity-Guidelines

## Compact Architect X-Ray & Production Control Manual

### `code_01_table62_ial_aal_combination_guard.py`
- **Linked Notes:** `Subject-03 -> Notes [4, 5]`
- **Threat Blocked:** Allowing single-factor AAL1 authentication on services handling PII or IAL2/IAL3 identities (Table 6-2 violation).
- **Trade-Offs:** Mandates multi-factor AAL2+ whenever personal data is accessed, increasing login friction on low-value portals.
- **Async Q&A 1:** Why forbid AAL1 with PII? EO 13681 and NIST Table 6-2 mandate MFA to protect any personal data.
- **Async Q&A 2:** How is STS verified? Explicit get_caller_identity() blocks unauthorized AWS accounts immediately.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table nist-xal-combination-audits; run cleanup_resources() to delete table.

### `code_02_ial2_ial3_identity_proofing_gate.py`
- **Linked Notes:** `Subject-03 -> Notes [1, 3, 9]`
- **Threat Blocked:** Onboarding high-assurance IAL2/IAL3 subscribers without authoritative source verification or physical presence.
- **Trade-Offs:** IAL3 requires supervised physical presence before a CSP representative, slowing remote customer acquisition.
- **Async Q&A 1:** Why separate IAL2 and IAL3? High-impact financial/legal transactions require physical presence to defeat remote synthetic fraud.
- **Async Q&A 2:** How are SQS queues checked safely? Paginated list_queues checks prefix before creation.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue nist-ial-proofing-alerts; run cleanup_resources() to delete queue.

### `code_03_remote_biometric_pad_fmr_guard.py`
- **Linked Notes:** `Subject-03 -> Notes [7, 8, 9]`
- **Threat Blocked:** Biometric sensors exceeding 10^-3 False Match Rate or remote captures lacking PAD/deepfake liveness checks.
- **Trade-Offs:** Strict FMR thresholds and PAD liveness may require retries under poor lighting or low-end cameras.
- **Async Q&A 1:** Why require PAD on remote biometrics? Defeats presentation and deepfake injection attacks during unattended enrollment.
- **Async Q&A 2:** How is idempotency ensured? UUIDv5 hashes capture IDs before publishing to SNS.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic nist-biometric-pad-events; run cleanup_resources() to delete topic.

### `code_04_trusted_referee_proofing_equity_guard.py`
- **Linked Notes:** `Subject-03 -> Notes [5, 9]`
- **Threat Blocked:** Excluding unbanked or thin-file applicants without establishing verified Trusted Referee vouching workflows.
- **Trade-Offs:** Requires vetting the Trusted Referee's identity assurance level and documenting the relationship.
- **Async Q&A 1:** Why support Trusted Referees in SP 800-63A-4? Promotes identity proofing equity without lowering assurance standards.
- **Async Q&A 2:** How are S3 objects purged? Paginated list_objects_v2 deletes all keys before bucket removal.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket nist-trusted-referee-audits-123456789012; run cleanup_resources() to purge bucket.

### `code_05_email_oob_kba_blocker.py`
- **Linked Notes:** `Subject-03 -> Notes [2, 3, 6]`
- **Threat Blocked:** Using deprecated Email Out-of-Band OTPs or Knowledge-Based Authentication (security questions) for login.
- **Trade-Offs:** Requires migrating legacy customers from email links/KBA onto modern cryptographic authenticators.
- **Async Q&A 1:** Why ban Email OOB and KBA? Email accounts lack cryptographic binding and KBA answers are easily guessed from breaches.
- **Async Q&A 2:** How is DynamoDB cleaned? Waiter table_not_exists guarantees zero leftover tables.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table nist-banned-authenticator-audits; run cleanup_resources() to delete table.

### `code_06_restricted_sms_voice_otp_guard.py`
- **Linked Notes:** `Subject-03 -> Notes [7, 8, 9]`
- **Threat Blocked:** Relying exclusively on Restricted SMS/PSTN Voice OTP without offering a non-restricted phishing-resistant option.
- **Trade-Offs:** Supports legacy mobile users while nudging enrollment toward WebAuthn passkeys or authenticator apps.
- **Async Q&A 1:** Why classify SMS/Voice OTP as Restricted in SP 800-63B-4? PSTN channels are vulnerable to SIM-swapping and SS7 interception.
- **Async Q&A 2:** How does SQS decouple alerts? Queues tenant OTP governance events without blocking authentication.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue nist-restricted-otp-alerts; run cleanup_resources() to delete queue.

### `code_07_aal2_phishing_resistant_passkey_guard.py`
- **Linked Notes:** `Subject-03 -> Notes [4, 9]`
- **Threat Blocked:** AAL2 relying parties failing to offer phishing-resistant passkeys or using unencrypted credential sync.
- **Trade-Offs:** Requires WebAuthn/FIDO2 server support and end-to-end encrypted cloud keychain synchronization.
- **Async Q&A 1:** Why prioritize synced passkeys at AAL2? Combines strong phishing resistance with seamless multi-device usability.
- **Async Q&A 2:** How are SNS topics cleaned? Paginated list_topics removes matching topic ARNs cleanly.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic nist-aal2-passkey-events; run cleanup_resources() to delete topic.

### `code_08_aal3_hardware_non_exportable_key_guard.py`
- **Linked Notes:** `Subject-03 -> Notes [1, 4, 9]`
- **Threat Blocked:** Accepting exportable/synced passkeys at AAL3 instead of hardware-bound keys with verifier impersonation resistance.
- **Trade-Offs:** Requires dedicated hardware security keys (FIPS 140-3 / PIV) that cannot export private keys across devices.
- **Async Q&A 1:** Why forbid synced keys at AAL3? AAL3 demands strict hardware possession and cryptographic binding to the verifier.
- **Async Q&A 2:** How is S3 bucket existence checked? head_bucket verifies state before writing audit objects.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket nist-aal3-hardware-audits-123456789012; run cleanup_resources() to purge bucket.

### `code_09_memorized_secret_8_15_64_unicode_guard.py`
- **Linked Notes:** `Subject-03 -> Notes [7, 9]`
- **Threat Blocked:** Enforcing legacy complexity/rotation rules or rejecting >=64-char Unicode passphrases and password-manager paste.
- **Trade-Offs:** Requires updating legacy database password columns to support full 64+ character UTF-8 passphrases.
- **Async Q&A 1:** Why ban composition rules and forced rotation in SP 800-63B-4? Forced rules cause predictable patterns while length + breach checks maximize entropy.
- **Async Q&A 2:** How are DynamoDB writes idempotent? Deterministic UUIDv5 keys prevent duplicate records.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table nist-password-policy-audits; run cleanup_resources() to delete table.

### `code_10_breached_password_rate_limit_guard.py`
- **Linked Notes:** `Subject-03 -> Notes [3, 7, 9]`
- **Threat Blocked:** Allowing passwords found in known breach corpora or unthrottled online password-guessing attacks.
- **Trade-Offs:** Requires maintaining an updated k-anonymity breach hash corpus and progressive lockout timers.
- **Async Q&A 1:** Why check breached password lists? Blocks credential stuffing using passwords leaked from third-party breaches.
- **Async Q&A 2:** How are queues cleaned? delete_queue handles NonExistentQueue cleanly for safe teardown.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue nist-guessing-blocklist-alerts; run cleanup_resources() to delete queue.

### `code_11_secure_account_recovery_no_kba_guard.py`
- **Linked Notes:** `Subject-03 -> Notes [2, 3, 9]`
- **Threat Blocked:** Re-binding lost authenticators via weak security questions (KBA) instead of equivalent IAL proofing.
- **Trade-Offs:** Users without a secondary registered authenticator must undergo full IAL re-proofing to recover access.
- **Async Q&A 1:** Why prohibit KBA during recovery? Account recovery is a prime target for social engineering bypasses.
- **Async Q&A 2:** How are SNS alerts routed? Publishes deterministic recovery audit tokens to security subscribers.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic nist-account-recovery-events; run cleanup_resources() to delete topic.

### `code_12_session_reauth_nonce_replay_guard.py`
- **Linked Notes:** `Subject-03 -> Notes [2, 6, 7]`
- **Threat Blocked:** Assertion/token replay attacks (reused Nonce) and stale sessions exceeding AAL re-authentication windows.
- **Trade-Offs:** Requires maintaining a distributed low-latency Nonce cache across authentication nodes.
- **Async Q&A 1:** Why enforce Nonce uniqueness? Prevents attackers from replaying captured authentication challenges.
- **Async Q&A 2:** How is S3 evidence preserved? Writes deterministic UUIDv5 compliance proofs for audit defense.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket nist-session-replay-audits-123456789012; run cleanup_resources() to purge bucket.

### `code_13_fal1_fal2_fal3_assertion_crypto_guard.py`
- **Linked Notes:** `Subject-03 -> Notes [1, 4, 5]`
- **Threat Blocked:** Federated assertions lacking RP encryption at FAL2 or Holder-of-Key Proof of Possession at FAL3.
- **Trade-Offs:** FAL3 requires cryptographic binding between the subscriber's key and the federated assertion.
- **Async Q&A 1:** Why require Holder-of-Key at FAL3? Prevents a stolen bearer assertion from being replayed by an attacker.
- **Async Q&A 2:** How is DynamoDB state verified? Waiter table_exists confirms table readiness before writes.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table nist-federation-assertion-audits; run cleanup_resources() to delete table.

### `code_14_front_channel_pii_fal2_enforcer.py`
- **Linked Notes:** `Subject-03 -> Notes [5, 6]`
- **Threat Blocked:** Transmitting PII-bearing assertions or using browser front-channel redirects at FAL1 instead of FAL2.
- **Trade-Offs:** Enforces encrypted assertions whenever claims travel through user browser redirects.
- **Async Q&A 1:** Why require FAL2 for front-channel federation? Browser history and referrer logs can leak unencrypted bearer assertions.
- **Async Q&A 2:** How are SQS messages deduplicated? UUIDv5 hashes flow IDs before sending clearance tokens.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue nist-frontchannel-fal-alerts; run cleanup_resources() to delete queue.

### `code_15_caep_ssf_continuous_eval_guard.py`
- **Linked Notes:** `Subject-03 -> Notes [9]`
- **Threat Blocked:** Federated RP sessions remaining active after an IdP credential revocation or high-risk CAEP/SSF signal.
- **Trade-Offs:** Requires subscribing Relying Parties to real-time Shared Signals Framework event streams.
- **Async Q&A 1:** Why adopt CAEP/SSF in SP 800-63C-4? Terminates compromised sessions immediately rather than waiting for token expiry.
- **Async Q&A 2:** How are SNS topics matched? Paginator verifies exact topic ARN suffix before publishing.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic nist-caep-ssf-signals; run cleanup_resources() to delete topic.

### `code_16_digital_identity_wallet_mdl_verifier.py`
- **Linked Notes:** `Subject-03 -> Notes [7, 9]`
- **Threat Blocked:** Accepting unverified digital wallets/mDLs or leaking cross-RP linkable identifiers instead of Pairwise PPIDs.
- **Trade-Offs:** Requires validating issuing authority trust anchors (PKI) on every wallet presentation.
- **Async Q&A 1:** Why use Pairwise Pseudonymous Identifiers? Prevents multiple Relying Parties from tracking a subscriber across services.
- **Async Q&A 2:** How is S3 bucket teardown handled? Handles NoSuchBucket gracefully for idempotent cleanup.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket nist-wallet-mdl-audits-123456789012; run cleanup_resources() to purge bucket.

### `code_17_data_minimization_claim_reference_guard.py`
- **Linked Notes:** `Subject-03 -> Notes [3, 5, 6]`
- **Threat Blocked:** Collecting full DOB/SSN when a boolean attribute reference (e.g., age >= 18) satisfies the business need.
- **Trade-Offs:** Requires designing RP authorization policies around minimal claims rather than raw identity records.
- **Async Q&A 1:** Why enforce attribute references? Reduces breach liability and upholds NIST disassociability principles.
- **Async Q&A 2:** How is DynamoDB cleaned? Waiter table_not_exists confirms complete teardown.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table nist-privacy-minimization-audits; run cleanup_resources() to delete table.

### `code_18_digital_identity_acceptance_statement_guard.py`
- **Linked Notes:** `Subject-03 -> Notes [3, 4]`
- **Threat Blocked:** Deploying identity systems without a complete 5-element Digital Identity Acceptance Statement (Section 5.5).
- **Trade-Offs:** Requires formal risk-officer documentation whenever compensating controls or xAL variances exist.
- **Async Q&A 1:** Why mandate the 5-point acceptance statement? Ensures transparent accountability for residual identity risks.
- **Async Q&A 2:** How are queues cleaned? delete_queue handles NonExistentQueue cleanly for safe teardown.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue nist-acceptance-statement-alerts; run cleanup_resources() to delete queue.
