# Topic: FATF Recommendation 20 Prompt Automated STR Filing & FIU Escalation Guard
# Keywords/Synonyms: FATF Recommendation 20, Suspicious Transaction Report STR, Prompt FIU Filing, Tipping Off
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
    "standard": "FATF-Recommendation-20-STR",
    "prompt_fiu_reporting": True,
    "zero_trust_account_lock": True
}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "FATFRec20STRQueue",
            "Effect": "Allow",
            "Action": ["sqs:CreateQueue", "sqs:DeleteQueue", "sqs:ListQueues"],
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

def validate_rec20_str_filing(reasonable_grounds_suspicion, prompt_fiu_submitted, customer_tipped_off):
    if customer_tipped_off:
        raise ValueError("FATF Rec 21 Violation: Tipping off customer about STR filing is strictly prohibited.")
    if reasonable_grounds_suspicion and not prompt_fiu_submitted:
        raise ValueError("FATF Rec 20 Violation: Confirmed AI/AML suspicion must be promptly reported to FIU.")
    return {"str_status": "FILED_PROMPTLY", "confidentiality": "INTACT"}

def provision_rec20_str_queue(sqs_client=None, queue_name="fincen-p12s5-rec20-str-fiu"):
    verify_account_lock()
    sqs = sqs_client or boto3.client("sqs", region_name=DEFAULT_REGION)
    try:
        paginator = sqs.get_paginator("list_queues")
        urls = [u for page in paginator.paginate(QueueNamePrefix=queue_name) for u in page.get("QueueUrls", [])]
        if urls:
            return {"queue_url": urls[0]}
        return {"queue_url": sqs.create_queue(QueueName=queue_name)["QueueUrl"]}
    except ClientError as exc:
        raise RuntimeError(f"SQS failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(sqs_client=None, queue_name="fincen-p12s5-rec20-str-fiu"):
    sqs = sqs_client or boto3.client("sqs", region_name=DEFAULT_REGION)
    try:
        url = sqs.get_queue_url(QueueName=queue_name)["QueueUrl"]
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
            raise
    return True

if __name__ == "__main__":
    print(validate_rec20_str_filing(True, True, False))
