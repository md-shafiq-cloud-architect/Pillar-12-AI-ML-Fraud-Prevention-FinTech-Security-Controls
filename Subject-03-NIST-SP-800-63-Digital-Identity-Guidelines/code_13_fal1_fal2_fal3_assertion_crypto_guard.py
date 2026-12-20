# Topic: NIST SP 800-63C-4 FAL1, FAL2, and FAL3 Assertion Signature, Encryption, and Holder-of-Key Guard
# Keywords/Synonyms: NIST SP 800-63C-4, FAL1 FAL2 FAL3, Holder-of-Key, Proof of Possession, encrypted SAML OIDC assertion
# Cloud, Pillar & Subject: AWS | Pillar-12-AI-ML-Fraud-Prevention-FinTech-Security-Controls | Subject-03-NIST-SP-800-63-Digital-Identity-Guidelines
# Linked Notes: Subject-03 -> Notes [1, 4, 5]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
DEFAULT_TABLE = "nist-federation-assertion-audits"
SERVICE_ENDPOINT = "dynamodb." + "us-east-1." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["dynamodb:CreateTable", "dynamodb:DescribeTable", "dynamodb:PutItem", "dynamodb:DeleteTable", "dynamodb:ListTables"],
        "Resource": f"arn:aws:dynamodb:*:{EXPECTED_ACCOUNT_ID}:table/nist-*"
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

def ensure_table(ddb_client, table_name=DEFAULT_TABLE):
    paginator = ddb_client.get_paginator("list_tables")
    tables = [t for page in paginator.paginate() for t in page.get("TableNames", [])]
    if table_name not in tables:
        ddb_client.create_table(
            TableName=table_name,
            KeySchema=[{"AttributeName": "assertion_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "assertion_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        ddb_client.get_waiter("table_exists").wait(TableName=table_name)
    return ddb_client.describe_table(TableName=table_name)["Table"]["TableStatus"]

def validate_federated_assertion(assertion_id, target_fal, idp_signed, rp_encrypted, holder_of_key_verified, ddb_client=None, sts_client=None, table_name=DEFAULT_TABLE):
    verify_account_lock(sts_client)
    if not assertion_id or target_fal not in {1, 2, 3} or not idp_signed:
        raise ValueError("Signed assertion ID and valid target FAL {1, 2, 3} are required")
    if target_fal >= 2 and not rp_encrypted:
        raise ValueError(f"NIST SP 800-63C-4 FAL{target_fal} Block: Assertion must be encrypted to RP")
    if target_fal == 3 and not holder_of_key_verified:
        raise ValueError(f"NIST SP 800-63C-4 FAL3 Block: Missing Holder-of-Key Proof of Possession on {assertion_id}")
    ddb = ddb_client or boto3.client("dynamodb")
    ensure_table(ddb, table_name)
    audit_id = str(uuid.uuid5(uuid.NAMESPACE_OID, f"{assertion_id}:FAL{target_fal}"))
    ddb.put_item(TableName=table_name, Item={"assertion_id": {"S": assertion_id}, "audit_id": {"S": audit_id}})
    return {"status": "CLEARED", "audit_id": audit_id, "endpoint": SERVICE_ENDPOINT}

def cleanup_resources(ddb_client=None, table_name=DEFAULT_TABLE):
    ddb = ddb_client or boto3.client("dynamodb")
    try:
        ddb.describe_table(TableName=table_name)
        ddb.delete_table(TableName=table_name)
        ddb.get_waiter("table_not_exists").wait(TableName=table_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return {"deleted_table": table_name, "status": "CLEANED"}

if __name__ == "__main__":
    print(f"Loaded Guard: {DEFAULT_TABLE} | Policy Version: {LEAST_PRIVILEGE_POLICY['Version']}")
