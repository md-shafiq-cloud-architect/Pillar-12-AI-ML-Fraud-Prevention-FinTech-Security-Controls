# Topic: Ransomware & Cyber-Extortion Advisory (FIN-2021-A004) Key Term & Wallet SAR Guard
# Keywords/Synonyms: FIN-2021-A004, CYBER-FIN-2021-A004, Ransomware Payment, Crypto Extortion Wallet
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
    "advisory": "FIN-2021-A004",
    "required_key_term": "CYBER-FIN-2021-A004",
    "zero_trust_account_lock": True
}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "RansomwareSARGuardParam",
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

def validate_ransomware_sar_filing(narrative_text, ransom_wallet_address, dfir_facilitator_msb_checked):
    if "CYBER-FIN-2021-A004" not in narrative_text:
        raise ValueError("FIN-2021-A004 Violation: Ransomware SAR narrative must contain 'CYBER-FIN-2021-A004'.")
    if not str(ransom_wallet_address).strip() or not dfir_facilitator_msb_checked:
        raise ValueError("FIN-2021-A004 Violation: Extortion wallet address and facilitator MSB check mandatory.")
    return {"key_term": "CYBER-FIN-2021-A004", "wallet_captured": True}

def deploy_ransomware_guard_flag(ssm_client=None, param_name="/fincen/p12s4/c12_ransomware_a004"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="CYBER_FIN2021_A004_LOCKED", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/p12s4/c12_ransomware_a004"):
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_ransomware_sar_filing("CYBER-FIN-2021-A004 extortion demand", "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh", True))
