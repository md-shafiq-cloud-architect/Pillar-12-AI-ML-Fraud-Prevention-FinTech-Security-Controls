# Topic: Cyber SAR Tipping-Off Prohibition (31 U.S.C. 5318(g)(2)) & 5-Year Digital Forensics Retention Guard
# Keywords/Synonyms: SAR Non-Disclosure Tipping Off, 31 USC 5318g2, 5 Year Cyber SAR Retention, Forensics Vault
# Cloud, Pillar & Subject: AWS | Pillar-12-AI-ML-Fraud-FinTech-Security | Subject-04-FinCEN-Cyber-SAR
# Linked Notes: Subject-04 (Note 64) -> Notes [1]

ADVISORY_FRAMEWORK = "FinCEN-FIN-2016-A005-Cyber-SAR"
COMPLIANCE_ENVELOPE = {
    "bank_threshold_usd": 5000.0,
    "msb_threshold_usd": 2000.0,
    "zero_trust_account_lock": True
}

def get_compliance_envelope():
    return dict(COMPLIANCE_ENVELOPE)


import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
DEFAULT_REGION = "us-east-1"
AUDIT_METADATA = {
    "statute": "31-USC-5318g2",
    "retention_years": 5,
    "zero_trust_account_lock": True
}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CyberSARConfidentialityParam",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter", "ssm:DescribeParameters"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=DEFAULT_REGION)
    identity = client.get_caller_identity()
    if identity.get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch: unauthorized AWS account.")
    return True

def validate_cyber_sar_confidentiality(external_breach_notice_mentions_sar, forensics_retention_years):
    if external_breach_notice_mentions_sar:
        raise ValueError("31 U.S.C. 5318(g)(2) Violation: Customer breach notification must never disclose SAR filing.")
    if forensics_retention_years < 5:
        raise ValueError("31 CFR 1010.430 Violation: Cyber SAR supporting IOC logs require 5-year retention.")
    return {"confidentiality_preserved": True, "retention_years": forensics_retention_years}

def deploy_cyber_confidentiality_flag(ssm_client=None, param_name="/fincen/p12s4/c18_cyber_confidentiality"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="NO_TIPPING_OFF_5YR_CYBER_VAULT", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/p12s4/c18_cyber_confidentiality"):
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_cyber_sar_confidentiality(False, 5))
