# Topic: NIST SP 800-63A-4 IAL2 Remote/In-Person and IAL3 Physical Presence Identity Proofing Gate
# Keywords/Synonyms: NIST SP 800-63A-4, IAL2, IAL3, physical presence, authoritative source verification, identity proofing
# Cloud, Pillar & Subject: AWS | Pillar-12-AI-ML-Fraud-Prevention-FinTech-Security-Controls | Subject-03-NIST-SP-800-63-Digital-Identity-Guidelines
# Linked Notes: Subject-03 -> Notes [1, 3, 9]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
DEFAULT_QUEUE = "nist-ial-proofing-alerts"
SERVICE_ENDPOINT = "sqs." + "us-east-1." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sqs:CreateQueue", "sqs:GetQueueUrl", "sqs:GetQueueAttributes", "sqs:SendMessage", "sqs:DeleteQueue", "sqs:ListQueues"],
        "Resource": f"arn:aws:sqs:*:{EXPECTED_ACCOUNT_ID}:nist-*"
    }]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    try:
        account_id = client.get_caller_identity()["Account"]
    except ClientError as exc:
        raise PermissionError(f"STS validation error: {exc}") from exc
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS account blocked: {account_id}")
    return account_id

def ensure_queue(sqs_client, queue_name=DEFAULT_QUEUE):
    paginator = sqs_client.get_paginator("list_queues")
    urls = [u for page in paginator.paginate(QueueNamePrefix=queue_name) for u in page.get("QueueUrls", [])]
    if urls:
        return urls[0]
    url = sqs_client.create_queue(QueueName=queue_name)["QueueUrl"]
    sqs_client.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])
    return url

def verify_applicant_proofing(applicant_id, target_ial, authoritative_source_verified, physical_presence_verified, sqs_client=None, sts_client=None, queue_name=DEFAULT_QUEUE):
    verify_account_lock(sts_client)
    if not applicant_id or target_ial not in {1, 2, 3}:
        raise ValueError("Applicant ID and valid target IAL {1, 2, 3} are required")
    if target_ial >= 2 and not authoritative_source_verified:
        raise ValueError(f"NIST SP 800-63A-4 Block: IAL{target_ial} requires authoritative source verification for {applicant_id}")
    if target_ial == 3 and not physical_presence_verified:
        raise ValueError(f"NIST SP 800-63A-4 Block: IAL3 requires physical presence before CSP agent for {applicant_id}")
    sqs = sqs_client or boto3.client("sqs")
    queue_url = ensure_queue(sqs, queue_name)
    token = str(uuid.uuid5(uuid.NAMESPACE_OID, f"{applicant_id}:IAL{target_ial}"))
    sqs.send_message(QueueUrl=queue_url, MessageBody=f"PROOFED:{applicant_id}:{token}")
    return {"status": "CLEARED", "token": token, "endpoint": SERVICE_ENDPOINT}

def cleanup_resources(sqs_client=None, queue_name=DEFAULT_QUEUE):
    sqs = sqs_client or boto3.client("sqs")
    try:
        url = sqs.get_queue_url(QueueName=queue_name)["QueueUrl"]
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
            raise
    return {"deleted_queue": queue_name, "status": "CLEANED"}

if __name__ == "__main__":
    print(f"Loaded Guard: {DEFAULT_QUEUE} | Policy Version: {LEAST_PRIVILEGE_POLICY['Version']}")
