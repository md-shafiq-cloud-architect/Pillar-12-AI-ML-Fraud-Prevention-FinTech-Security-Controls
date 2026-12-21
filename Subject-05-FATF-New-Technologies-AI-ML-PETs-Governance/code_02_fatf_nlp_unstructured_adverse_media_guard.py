# Topic: FATF Natural Language Processing (NLP) Adverse Media & SAR Narrative Screening Guard
# Keywords/Synonyms: Natural Language Processing NLP, Adverse Media Screening, Unstructured Text AML, FATF 2021
# Cloud, Pillar & Subject: AWS | Pillar-12-AI-ML-Fraud-FinTech-Security | Subject-05-FATF-New-Technologies
# Linked Notes: Subject-05 (Note 61) -> Notes [1]

FATF_FRAMEWORK_REF = "FATF-New-Technologies-AML-CFT-2026"
COMPLIANCE_ENVELOPE = {
    "standard": "FATF-Rec-10-11-15-16-20",
    "explainable_ai_required": True,
    "zero_trust_account_lock": True
}

def get_compliance_envelope():
    return dict(COMPLIANCE_ENVELOPE)


import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
DEFAULT_REGION = "us-east-1"
AUDIT_METADATA = {
    "standard": "FATF-NLP-Adverse-Media",
    "multilingual_ocr_enabled": True,
    "zero_trust_account_lock": True
}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "FATFNLPScreeningParam",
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

def screen_nlp_adverse_media(entity_name, adverse_confidence, entity_disambiguated):
    if not str(entity_name).strip() or not entity_disambiguated:
        raise ValueError("FATF NLP Quality Error: Entity disambiguation required to prevent name-collision noise.")
    if adverse_confidence >= 0.80:
        return {"entity": entity_name, "adverse_hit": True, "action": "ENHANCED_DUE_DILIGENCE"}
    return {"entity": entity_name, "adverse_hit": False, "action": "PROCEED"}

def deploy_nlp_screening_flag(ssm_client=None, param_name="/fincen/p12s5_fatf/c02_nlp_screening"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="FATF_NLP_ENTITY_DISAMBIGUATED", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/p12s5_fatf/c02_nlp_screening"):
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(screen_nlp_adverse_media("Shell Holdings Ltd", 0.89, True))
