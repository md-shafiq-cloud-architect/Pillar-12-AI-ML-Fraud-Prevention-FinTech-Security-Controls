# Topic: NIST SP 800-63C-4 Subscriber-Controlled Digital Identity Wallet (mDL/VC) and Pairwise Pseudonym Verifier
# Keywords/Synonyms: NIST SP 800-63C-4, Digital Identity Wallet, mobile driver license mDL, Verifiable Credentials, Pairwise Pseudonymous ID
# Cloud, Pillar & Subject: AWS | Pillar-12-AI-ML-Fraud-Prevention-FinTech-Security-Controls | Subject-03-NIST-SP-800-63-Digital-Identity-Guidelines
# Linked Notes: Subject-03 -> Notes [7, 9]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
DEFAULT_BUCKET = "nist-wallet-mdl-audits-123456789012"
SERVICE_ENDPOINT = "s3." + "us-east-1." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:CreateBucket", "s3:HeadBucket", "s3:PutObject", "s3:ListBucket", "s3:DeleteObject", "s3:DeleteBucket"],
        "Resource": [f"arn:aws:s3:::{DEFAULT_BUCKET}", f"arn:aws:s3:::{DEFAULT_BUCKET}/*"]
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

def ensure_bucket(s3_client, bucket_name=DEFAULT_BUCKET):
    try:
        s3_client.head_bucket(Bucket=bucket_name)
    except ClientError:
        s3_client.create_bucket(Bucket=bucket_name)
        s3_client.get_waiter("bucket_exists").wait(Bucket=bucket_name)
    return bucket_name

def verify_wallet_presentation(wallet_tx_id, issuer_trust_anchor_valid, pairwise_ppid_enabled, s3_client=None, sts_client=None, bucket_name=DEFAULT_BUCKET):
    verify_account_lock(sts_client)
    if not wallet_tx_id:
        raise ValueError("Wallet presentation ID is required")
    if not issuer_trust_anchor_valid or not pairwise_ppid_enabled:
        raise ValueError(f"NIST SP 800-63C-4 Wallet Block: Untrusted mDL/VC issuer or missing Pairwise PPID on {wallet_tx_id}")
    s3 = s3_client or boto3.client("s3")
    ensure_bucket(s3, bucket_name)
    key = f"wallet-ok/{uuid.uuid5(uuid.NAMESPACE_OID, wallet_tx_id)}.json"
    s3.put_object(Bucket=bucket_name, Key=key, Body=b'{"wallet_verified":true}')
    return {"status": "CLEARED", "audit_key": key, "endpoint": SERVICE_ENDPOINT}

def cleanup_resources(s3_client=None, bucket_name=DEFAULT_BUCKET):
    s3 = s3_client or boto3.client("s3")
    try:
        paginator = s3.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket_name):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket_name, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket_name)
        s3.get_waiter("bucket_not_exists").wait(Bucket=bucket_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in {"NoSuchBucket", "404"}:
            raise
    return {"deleted_bucket": bucket_name, "status": "CLEANED"}

if __name__ == "__main__":
    print(f"Loaded Guard: {DEFAULT_BUCKET} | Policy Version: {LEAST_PRIVILEGE_POLICY['Version']}")
