# Topic: Cumulative Cyber-Event SAR Aggregation Guard for Repeated Automated Probes & Attacks
# Keywords/Synonyms: Cumulative Cyber SAR, FIN-2016-A005 Section II, Automated Credential Stuffing Aggregation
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
    "advisory": "FIN-2016-A005-Sec-II",
    "cumulative_sar_enabled": True,
    "zero_trust_account_lock": True
}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CumulativeCyberSARParam",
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

def build_cumulative_cyber_sar(same_attack_vector, incident_amounts_usd, window_days):
    if not same_attack_vector:
        raise ValueError("FIN-2016-A005 Sec II Violation: Cumulative SAR requires common attack modus operandi.")
    if window_days > 90:
        raise ValueError("SAR Continuing Activity Limit: Cumulative window cannot exceed 90 days.")
    total_usd = sum(incident_amounts_usd)
    return {"event_count": len(incident_amounts_usd), "cumulative_usd": total_usd, "filing_type": "CUMULATIVE_CYBER_SAR"}

def deploy_cumulative_cyber_flag(ssm_client=None, param_name="/fincen/p12s4/c08_cumulative_cyber"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="CUMULATIVE_CYBER_SAR_90D_LOCK", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/p12s4/c08_cumulative_cyber"):
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(build_cumulative_cyber_sar(True, [1200.0, 2400.0, 3100.0], 30))
