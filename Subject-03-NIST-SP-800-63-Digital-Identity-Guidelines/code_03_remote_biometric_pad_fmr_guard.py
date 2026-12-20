# Topic: NIST SP 800-63-4 Biometric False Match Rate (FMR 10^-3) and Remote PAD/Deepfake Guard
# Keywords/Synonyms: NIST SP 800-63A-4, SP 800-63B-4, False Match Rate, FMR, Presentation Attack Detection, PAD deepfake
# Cloud, Pillar & Subject: AWS | Pillar-12-AI-ML-Fraud-Prevention-FinTech-Security-Controls | Subject-03-NIST-SP-800-63-Digital-Identity-Guidelines
# Linked Notes: Subject-03 -> Notes [7, 8, 9]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
MAX_BIOMETRIC_FMR = 0.001
DEFAULT_TOPIC = "nist-biometric-pad-events"
SERVICE_ENDPOINT = "sns." + "us-east-1." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sns:CreateTopic", "sns:GetTopicAttributes", "sns:Publish", "sns:DeleteTopic", "sns:ListTopics"],
        "Resource": f"arn:aws:sns:*:{EXPECTED_ACCOUNT_ID}:nist-*"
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

def ensure_topic(sns_client, topic_name=DEFAULT_TOPIC):
    paginator = sns_client.get_paginator("list_topics")
    arns = [t["TopicArn"] for page in paginator.paginate() for t in page.get("Topics", [])]
    matched = [a for a in arns if a.endswith(f":{topic_name}")]
    topic_arn = matched[0] if matched else sns_client.create_topic(Name=topic_name)["TopicArn"]
    sns_client.get_topic_attributes(TopicArn=topic_arn)
    return topic_arn

def validate_biometric_capture(capture_id, fmr_rate, pad_liveness_verified, sns_client=None, sts_client=None, topic_name=DEFAULT_TOPIC):
    verify_account_lock(sts_client)
    if not capture_id or fmr_rate <= 0:
        raise ValueError("Capture ID and positive FMR rate are required")
    if fmr_rate > MAX_BIOMETRIC_FMR or not pad_liveness_verified:
        raise ValueError(f"NIST SP 800-63-4 Biometric Block: FMR {fmr_rate} exceeds 10^-3 or failed PAD liveness on {capture_id}")
    sns = sns_client or boto3.client("sns")
    topic_arn = ensure_topic(sns, topic_name)
    token = str(uuid.uuid5(uuid.NAMESPACE_OID, capture_id))
    sns.publish(TopicArn=topic_arn, Message=f"BIOMETRIC_OK:{capture_id}:{token}")
    return {"status": "CLEARED", "token": token, "endpoint": SERVICE_ENDPOINT}

def cleanup_resources(sns_client=None, topic_name=DEFAULT_TOPIC):
    sns = sns_client or boto3.client("sns")
    paginator = sns.get_paginator("list_topics")
    for page in paginator.paginate():
        for item in page.get("Topics", []):
            if item["TopicArn"].endswith(f":{topic_name}"):
                sns.delete_topic(TopicArn=item["TopicArn"])
    return {"deleted_topic": topic_name, "status": "CLEANED"}

if __name__ == "__main__":
    print(f"Loaded Guard: {DEFAULT_TOPIC} | Policy Version: {LEAST_PRIVILEGE_POLICY['Version']}")
