# Topic: FinCEN FIN-2016-A005 Cyber-Event vs Cyber-Enabled Crime Classification Guard
# Keywords/Synonyms: FIN-2016-A005, Cyber-Event, Cyber-Enabled Crime, Cyber-Related Information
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
    "advisory": "FIN-2016-A005",
    "pillar": "Pillar-12-AI-ML-Fraud-Prevention-FinTech-Security-Controls",
    "zero_trust_account_lock": True
}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CyberEventClassifierParam",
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

def classify_fincen_cyber_incident(unauthorized_system_access, used_computer_for_fraud_or_ml):
    if not unauthorized_system_access and not used_computer_for_fraud_or_ml:
        raise ValueError("FIN-2016-A005 Scope Error: Incident is neither a Cyber-Event nor Cyber-Enabled Crime.")
    category = []
    if unauthorized_system_access:
        category.append("CYBER_EVENT")
    if used_computer_for_fraud_or_ml:
        category.append("CYBER_ENABLED_CRIME")
    return {"classifications": category, "advisory": "FIN-2016-A005"}

def deploy_cyber_classifier_flag(ssm_client=None, param_name="/fincen/p12s4/c01_cyber_classifier"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="CYBER_EVENT_ENABLED_CLASSIFIER", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/p12s4/c01_cyber_classifier"):
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(classify_fincen_cyber_incident(True, True))
