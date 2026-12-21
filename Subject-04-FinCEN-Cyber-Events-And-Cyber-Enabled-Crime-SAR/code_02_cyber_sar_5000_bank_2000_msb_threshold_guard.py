# Topic: Mandatory Cyber-Event SAR Threshold Guard ($5,000 Bank vs $2,000 MSB Exposure)
# Keywords/Synonyms: 5000 Bank SAR Threshold, 2000 MSB SAR Threshold, FIN-2016-A005 Section I, Funds At Risk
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
    "advisory": "FIN-2016-A005-Sec-I",
    "bank_threshold_usd": 5000.0,
    "msb_threshold_usd": 2000.0
}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CyberSARThresholdParam",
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

def evaluate_mandatory_cyber_sar(institution_type, funds_stolen_or_at_risk_usd, sar_triggered):
    inst = str(institution_type).strip().upper()
    if inst not in {"BANK", "MSB"}:
        raise ValueError("Institution type must be BANK or MSB.")
    threshold = 2000.0 if inst == "MSB" else 5000.0
    if funds_stolen_or_at_risk_usd >= threshold and not sar_triggered:
        raise ValueError(f"FIN-2016-A005 Violation: {inst} cyber exposure >=${threshold} requires mandatory SAR.")
    return {"institution": inst, "threshold_usd": threshold, "mandatory_sar": funds_stolen_or_at_risk_usd >= threshold}

def deploy_cyber_threshold_flag(ssm_client=None, param_name="/fincen/p12s4/c02_cyber_threshold"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="BANK_5K_MSB_2K_CYBER_SAR", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/p12s4/c02_cyber_threshold"):
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(evaluate_mandatory_cyber_sar("MSB", 2000.0, True))
