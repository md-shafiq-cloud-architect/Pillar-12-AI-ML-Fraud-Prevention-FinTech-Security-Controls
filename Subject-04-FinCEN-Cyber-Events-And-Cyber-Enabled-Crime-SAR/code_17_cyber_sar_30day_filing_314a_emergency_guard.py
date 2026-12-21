# Topic: Cyber-Event 30-Day Mandatory SAR SLA & FinCEN Financial Institutions Hotline / 314(a) Guard
# Keywords/Synonyms: 30 Day Cyber SAR SLA, FinCEN Hotline 866-556-3974, Section 314a Law Enforcement Rapid Trace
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
FINCEN_HOTLINE = "866-556-3974"
AUDIT_METADATA = {
    "advisory": "FIN-2016-A005-Hotline",
    "fincen_hotline": "866-556-3974",
    "zero_trust_account_lock": True
}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CyberSARSLAGuardParam",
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

def validate_cyber_sar_sla(days_since_detection, subject_identified, active_heist_in_progress, hotline_called):
    max_days = 30 if subject_identified else 60
    if days_since_detection > max_days:
        raise ValueError(f"31 CFR 1020.320 Violation: Cyber SAR exceeded {max_days}-day filing deadline.")
    if active_heist_in_progress and not hotline_called:
        raise ValueError(f"FIN-2016-A005 Alert: Active cyber heist requires immediate call to {FINCEN_HOTLINE}.")
    return {"within_sla": True, "max_days": max_days, "hotline": FINCEN_HOTLINE}

def deploy_cyber_sla_flag(ssm_client=None, param_name="/fincen/p12s4/c17_cyber_sar_sla"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="CYBER_SAR_30D_HOTLINE_LOCK", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/p12s4/c17_cyber_sar_sla"):
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_cyber_sar_sla(12, True, True, True))
