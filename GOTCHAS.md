# Gotchas

From the dev.to article "Granting Muse.ai AWS Access". These bit me during the PoC, in roughly the order I hit them.

- A self-signed leaf certificate cannot be its own trust anchor. You need a real CA to leaf chain, the leaf needs a non-empty Subject and Digital Signature key usage, and SPIFFE-only identity does not work. The trust policy condition that worked was `aws:PrincipalTag/x509SAN/URI` with the SPIFFE URI. CN and bare `sts:SourceIdentity` conditions did not.
- The trust policy needs `sts:AssumeRole`, `sts:TagSession`, and `sts:SetSourceIdentity`. Missing the last one fails with a generic error.
- Custom role session names need `acceptRoleSessionName` on the profile. Leave it off. The certificate serial as session name is better attribution.
- `aws_signing_helper` wants the ML-DSA private key in seed-plus-expanded format. Seed-only fails to parse. This took longer to find than the rest of the setup combined.
- Revocation is coarse. There is no OCSP, the usual protocol for checking whether a certificate has been revoked. The kill switch is disabling the profile or trust anchor and revoking active sessions. My CA key was generated in memory and not retained, so rotation means a new CA and a trust anchor update before the leaf expires in March 2027. Fine for a PoC, not a lifecycle.
- The private key is a file on the agent's VM, readable by the agent process. A hardware-backed P-256 key would fix that and lose post-quantum. Pick your poison; I picked ML-DSA and a short-lived, narrowly scoped certificate.
- Everything the agent reads lands in a third-party model context, and everything it reads can carry prompt injection, meaning hostile instructions hidden in data the agent reads: tags, stack descriptions, log lines, S3 keys. Propose-only limits what the agent can change, not what it can leak. Keep secrets out of Lambda and ECS environment variables, EC2 user data, and S3 keys. ViewOnly can read all of them.
