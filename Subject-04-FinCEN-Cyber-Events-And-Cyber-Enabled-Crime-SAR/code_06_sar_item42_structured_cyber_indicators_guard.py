# Topic: FinCEN SAR XML Schema 2.0 Item 42 Structured Cyber-Related Indicators Guard
# Keywords/Synonyms: SAR Item 42 Cyber Indicators, IP Address, MAC Address, Device Identifier, UTC Timestamp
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
    "schema": "CTR-SAR-XML-2.0",
    "item_number": "Item-42",
    "zero_trust_account_lock": True
}
ALLOWED_CYBER_TYPES = {"IP_ADDRESS", "C2_IP", "MAC_ADDRESS", "DEVICE_ID", "SYSTEM_AFFECTED", "SUSPICIOUS_EMAIL", "SUSPICIOUS_FILE", "WALLET_ADDRESS"}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CyberItem42SchemaParam",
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

def validate_sar_item42_indicators(indicators_list):
    if not indicators_list:
        raise ValueError("FIN-2016-A005 Sec II Violation: Cyber SAR requires structured cyber-related indicators.")
    for item in indicators_list:
        itype = str(item.get("type", "")).upper()
        if itype not in ALLOWED_CYBER_TYPES or not str(item.get("value", "")).strip() or not str(item.get("utc_timestamp", "")).strip():
            raise ValueError(f"SAR Item 42 Schema Error: Invalid or incomplete cyber indicator {item}.")
    return {"item42_count": len(indicators_list), "schema": "CTR-SAR-XML-2.0"}

def deploy_item42_schema_flag(ssm_client=None, param_name="/fincen/p12s4/c06_item42_indicators"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="SAR_ITEM42_CYBER_INDICATORS", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/p12s4/c06_item42_indicators"):
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    inds = [{"type": "IP_ADDRESS", "value": "198.51.100.42", "utc_timestamp": "2026-12-21T05:10:00Z"}]
    print(validate_sar_item42_indicators(inds))
