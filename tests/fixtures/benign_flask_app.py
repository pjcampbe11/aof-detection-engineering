# Ordinary app code - must NOT match
import boto3
sts = boto3.client("sts")
print(sts.get_caller_identity())
client = boto3.client("bedrock-runtime")
