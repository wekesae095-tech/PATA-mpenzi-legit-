# Amazon Rekognition setup for Pata Mpenzi Legit

## Current integration boundary

When `AWS_REKOGNITION_ENABLED=true`, the API uses Amazon Rekognition `CompareFaces` to compare the submitted camera selfie against each of the member's four stored profile photos. All four comparisons must pass the configured similarity threshold (default 90) before a verification session can continue.

The live liveness session and final signed decision webhook remain on the existing Didit workflow. This is intentionally a hybrid integration: Rekognition CompareFaces does **not** prove that a capture is live. Do not remove the liveness provider or unlock accounts based on still-image comparison alone.

## Render environment

Set these server-side environment variables on the API service:

- `AWS_REKOGNITION_ENABLED=true`
- `AWS_REGION=ap-south-1`
- `AWS_FACE_MATCH_THRESHOLD=90`

Keep the existing Didit variables configured until an AWS Face Liveness client flow and result-verification webhook have been separately implemented and tested:

- `DIDIT_API_KEY`
- `DIDIT_WORKFLOW_ID`
- `DIDIT_WEBHOOK_SECRET`

Do not add AWS credentials to Git, frontend JavaScript, APK assets, or chat. Prefer an IAM role attached to the hosting service. If the host cannot attach a role, use its encrypted secret manager and a dedicated least-privilege IAM identity; never use root-account access keys.

## Least-privilege IAM policy

Attach a policy scoped to only the required action:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CompareVerificationFacesOnly",
      "Effect": "Allow",
      "Action": ["rekognition:CompareFaces"],
      "Resource": "*"
    }
  ]
}
```

Rekognition `CompareFaces` does not support resource-level ARNs, so the action is restricted instead. The IAM identity should have no console, billing, user-management, or unrelated Rekognition permissions.

## Validation before enabling

1. Confirm the AWS account is fully activated and Rekognition is available in `ap-south-1`.
2. Configure the hosting IAM role/secret manager and the three AWS environment variables.
3. Run backend tests and a staging-only comparison with consenting test images.
4. Confirm four separate profile-photo comparisons, rejection on any failed match, and that the Didit liveness result is still mandatory.
5. Check AWS pricing and usage limits before enabling for members.

No production deployment or AWS API call is performed by adding this configuration. Keep the feature disabled until the hosting credentials and staging checks are complete.
