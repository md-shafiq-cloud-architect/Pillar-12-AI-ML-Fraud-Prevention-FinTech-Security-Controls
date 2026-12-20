# Topic: FATF Digital ID and GenAI Deepfake e-KYC Presentation/Injection Attack Detection Guard
# Keywords/Synonyms: deepfake e-KYC, liveness detection, PAD, IAD, video injection spoofing, FATF Digital ID
# Cloud, Pillar & Subject: AWS | Pillar-12-AI-ML-Fraud-Prevention-FinTech-Security-Controls | Subject-01-FATF-New-Technologies-AML-CFT-Opportunities-Challenges
# Linked Notes: Subject-01 -> Notes [3, 8]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
MIN_LIVENESS_CONFIDENCE = 0.90
DEFAULT_BUCKET = "p12-ekyc-liveness-proofs-123456789012"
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

def verify_ekyc_liveness_session(session_id, liveness_score, virtual_camera_injected, s3_client=None, sts_client=None, bucket_name=DEFAULT_BUCKET):
    verify_account_lock(sts_client)
    if not session_id or liveness_score < 0.0 or liveness_score > 1.0:
        raise ValueError("Session ID and normalized liveness score [0.0..1.0] are required")
    if virtual_camera_injected or liveness_score < MIN_LIVENESS_CONFIDENCE:
        raise ValueError(f"FATF e-KYC/Deepfake Block: Injection detected or low liveness ({liveness_score}) on {session_id}")
    s3 = s3_client or boto3.client("s3")
    ensure_bucket(s3, bucket_name)
    key = f"liveness-ok/{uuid.uuid5(uuid.NAMESPACE_OID, session_id)}.json"
    s3.put_object(Bucket=bucket_name, Key=key, Body=b'{"pad_iad_passed":true}')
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
