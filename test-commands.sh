#!/usr/bin/env bash
# Allow/deny test matrix, run as the agent identity (profile muse-propose).
# Should succeed: allowlisted type, ResourceTypes declared
aws cloudformation create-change-set --profile muse-propose \
  --stack-name muse-poc-hello --change-set-name test-update \
  --change-set-type UPDATE --template-body file://template.yaml \
  --resource-types AWS::SQS::Queue

# Should be denied: IAM resource type
aws cloudformation create-change-set --profile muse-propose \
  --stack-name muse-poc-iam-test --change-set-name test-iam \
  --change-set-type CREATE --template-body file://template-iam.yaml \
  --resource-types AWS::IAM::Role

# Should be denied: no ResourceTypes parameter (Null condition)
aws cloudformation create-change-set --profile muse-propose \
  --stack-name muse-poc-nort-test --change-set-name test-nort \
  --change-set-type CREATE --template-body file://template.yaml

# Should be denied: trimmed types (S3 / Events / Scheduler)
aws cloudformation create-change-set --profile muse-propose \
  --stack-name muse-poc-s3-test --change-set-name test-s3 \
  --change-set-type CREATE --template-body file://template-s3.yaml \
  --resource-types AWS::S3::Bucket

# Should be denied: IMPORT change set (ImportResourceTypes condition)
aws cloudformation create-change-set --profile muse-propose \
  --stack-name muse-poc-import-test --change-set-name test-import \
  --change-set-type IMPORT --template-body file://template-import.yaml \
  --resource-types AWS::SQS::Queue \
  --resources-to-import '[{"ResourceType":"AWS::SQS::Queue","LogicalResourceId":"HelloQueue","ResourceIdentifier":{"QueueUrl":"https://sqs.ap-southeast-1.amazonaws.com/123456789012/muse-poc-hello"}}]'

# Should be denied: skipping validation
aws cloudformation create-change-set --profile muse-propose \
  --stack-name muse-poc-hello --change-set-name test-noval \
  --change-set-type UPDATE --template-body file://template.yaml \
  --resource-types AWS::SQS::Queue --disable-validation

# Should be denied: executing its own change set
aws cloudformation execute-change-set --profile muse-propose \
  --stack-name muse-poc-hello --change-set-name test-update
