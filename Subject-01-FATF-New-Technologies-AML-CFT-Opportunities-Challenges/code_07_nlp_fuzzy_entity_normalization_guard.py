# Topic: FATF New Technologies NLP Entity Extraction and Fuzzy String Normalization Guard
# Keywords/Synonyms: NLP entity resolution, fuzzy logic matching, string normalization, shell company link, FATF
# Cloud, Pillar & Subject: AWS | Pillar-12-AI-ML-Fraud-Prevention-FinTech-Security-Controls | Subject-01-FATF-New-Technologies-AML-CFT-Opportunities-Challenges
# Linked Notes: Subject-01 -> Notes [3, 7]
import os
import re
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
SANCTIONED_NORMALIZED_ENTITIES = {"ACME GLOBAL", "SHADOW HOLDINGS"}
DEFAULT_TOPIC = "p12-nlp-entity-matches"
SERVICE_ENDPOINT = "sns." + "us-east-1." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sns:CreateTopic", "sns:GetTopicAttributes", "sns:Publish", "sns:DeleteTopic", "sns:ListTopics"],
        "Resource": f"arn:aws:sns:*:{EXPECTED_ACCOUNT_ID}:p12-*"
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

def resolve_normalized_entity(raw_entity_name, sns_client=None, sts_client=None, topic_name=DEFAULT_TOPIC):
    verify_account_lock(sts_client)
    if not raw_entity_name or not raw_entity_name.strip():
        raise ValueError("Entity name is required for NLP normalization")
    cleaned = re.sub(r"\b(LLC|LTD|LIMITED|INC|CORP)\b", "", raw_entity_name.upper()).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    if cleaned in SANCTIONED_NORMALIZED_ENTITIES:
        raise ValueError(f"FATF NLP Entity Match: Normalized '{raw_entity_name}' -> '{cleaned}' hit watchlist")
    sns = sns_client or boto3.client("sns")
    topic_arn = ensure_topic(sns, topic_name)
    token = str(uuid.uuid5(uuid.NAMESPACE_OID, cleaned))
    sns.publish(TopicArn=topic_arn, Message=f"CLEARED:{cleaned}:{token}")
    return {"status": "CLEARED", "normalized": cleaned, "endpoint": SERVICE_ENDPOINT}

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
