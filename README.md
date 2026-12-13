# Muse AWS propose-only PoC

Companion code for the dev.to article "Granting Muse.ai AWS Access: My Agent
Has Its Own IAM Role, and It Still Can't Deploy".

An external personal agent (Muse) authenticates to AWS with an ML-DSA-65
certificate via IAM Roles Anywhere. It can view the account and propose
CloudFormation change sets under a `cloudformation:ResourceTypes` allowlist.
It cannot deploy. A human executes change sets through a scoped IAM Identity
Center permission set.

## Contents

- `policies/trust-policy.json` - role trust policy pinning the trust anchor
  ARN and the certificate SPIFFE URI SAN. Account ID redacted.
- `policies/propose-policy.json` - the agent's propose-only inline policy:
  ResourceTypes allowlist, IMPORT and service-role blocks, explicit denies
  on execute and identity services. Account ID redacted.
- `policies/executor-policy.json` - the human executor permission set policy.
- `template.yaml` - the one-queue SQS template used in the PoC.
- `test-commands.sh` - the allow/deny test matrix, run as the agent identity.
- `scripts/` - ML-DSA key and certificate chain generation, plus the key
  format conversion `aws_signing_helper` needs (seed plus expanded).
- `aws-config.example` - the `credential_process` profile shape.
- `GOTCHAS.md` - setup and design gotchas from the PoC.

## Setup order

1. Generate the CA and leaf (non-empty Subject, leaf `CA:false`, Digital
   Signature key usage). Keep the private key where the agent runs; never
   paste it into chat.
2. Register the CA as a Roles Anywhere trust anchor.
3. Create the role with ViewOnlyAccess plus `policies/propose-policy.json`.
4. Create a Roles Anywhere profile with `--duration-seconds 3600`.
5. Verify: `aws sts get-caller-identity --profile muse-propose`. The session
   name is the certificate serial.

## Warnings

- `--import-existing-resources` on a CREATE change set adopts existing
  resources with custom names, and no IAM condition key we found blocks it.
  Check `ImportExistingResources` on every CREATE before executing.
- Type-level allowlisting does not see properties. DynamoDB resource
  policies, alarm EC2 actions, and similar property-level risks need human
  review of the Template tab.
- Revocation is coarse: disable the profile or trust anchor and revoke
  active sessions.
