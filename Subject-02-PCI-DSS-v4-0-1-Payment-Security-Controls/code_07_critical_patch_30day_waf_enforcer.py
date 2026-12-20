# Topic: PCI DSS v4.0.1 Requirement 6.3.3 30-Day Critical Patch and Requirement 6.4.2 Automated WAF Guard
# Keywords/Synonyms: PCI DSS Req 6.3.3, Req 6.4.2, critical patch 30 days, Web Application Firewall, WAF
# Cloud, Pillar & Subject: AWS | Pillar-12-AI-ML-Fraud-Prevention-FinTech-Security-Controls | Subject-02-PCI-DSS-v4-0-1-Payment-Security-Controls
# Linked Notes: Subject-02 -> Notes [1]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
MAX_CRITICAL_PATCH_DAYS = 30
DEFAULT_TOPIC = "pci-patch-waf-alerts"
SERVICE_ENDPOINT = "sns." + "us-east-1." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sns:CreateTopic", "sns:GetTopicAttributes", "sns:Publish", "sns:DeleteTopic", "sns:ListTopics"],
        "Resource": f"arn:aws:sns:*:{EXPECTED_ACCOUNT_ID}:pci-*"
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

def check_app_patch_and_waf(app_id, critical_patch_age_days, waf_blocking_mode, sns_client=None, sts_client=None, topic_name=DEFAULT_TOPIC):
    verify_account_lock(sts_client)
    if not app_id or critical_patch_age_days < 0:
        raise ValueError("Application ID and non-negative patch age are required")
    if critical_patch_age_days > MAX_CRITICAL_PATCH_DAYS or not waf_blocking_mode:
        raise ValueError(f"PCI DSS Req 6 Violation: Overdue critical patch ({critical_patch_age_days}d > 30d) or inactive WAF on {app_id}")
    sns = sns_client or boto3.client("sns")
    topic_arn = ensure_topic(sns, topic_name)
    token = str(uuid.uuid5(uuid.NAMESPACE_OID, app_id))
    sns.publish(TopicArn=topic_arn, Message=f"CLEARED:{app_id}:{token}")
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
