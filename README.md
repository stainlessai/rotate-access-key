# rotate-access-key

Self-service AWS IAM access-key rotation, MFA-gated. A user runs the script to
replace their own access key: it validates MFA, confirms the rotation is actually
MFA-enforced, creates a new key, installs it into `~/.aws/credentials`, verifies it
works, then deactivates and deletes the old one — failing safe so you're never
locked out.

## Install

Single self-contained Bash script. Pick one:

```bash
# A) Download just the script onto your PATH
curl -fsSL https://raw.githubusercontent.com/stainlessai/rotate-access-key/main/rotate_access_key.sh \
  -o ~/bin/rotate-access-key        # or /usr/local/bin/rotate-access-key
chmod +x ~/bin/rotate-access-key

# B) Clone the repo and run in place
git clone https://github.com/stainlessai/rotate-access-key.git
cd rotate-access-key && chmod +x rotate_access_key.sh
```

Requires `aws` CLI v2 and `jq` (`brew install awscli jq` on macOS). Confirm what
you downloaded before running it — it manages live credentials.

## Usage

```bash
./rotate_access_key.sh [--dry-run] [--replace] [aws-profile]
```

- `--dry-run` — validate everything read-only (profile, IAM user, MFA device, MFA
  code → acquires a real MFA session, 2-key limit) but change nothing.
- `--replace` — if already at the 2-key AWS limit, free a slot instead of aborting:
  delete an Inactive key if one exists, else delete the current profile key first
  (delete-first; gives up the create-then-verify safety window).
- `aws-profile` — the `~/.aws/credentials` profile to rotate (default: `default`).

## How it works (safe ordering)

1. Reads the profile's current key + IAM user; looks up the MFA device.
2. Prompts for the MFA code → short-lived MFA session (`sts get-session-token`).
3. Confirms MFA is enforced for `iam:CreateAccessKey` via `SimulatePrincipalPolicy`
   (exits if the policy would allow key creation without MFA).
4. Creates the new key, backs up `~/.aws/credentials`, installs the new key.
5. Verifies the new key (with retry for IAM propagation).
6. Only then deactivates + deletes the old key.

If the new key fails to verify, the old key is left active (or, with `--replace`
delete-first, the still-valid MFA session is used to recover) — never a lockout.

## Prerequisites

- `aws` CLI v2 and `jq`.
- An enrolled MFA device on the IAM user.
- The caller's IAM policy must grant (scoped to the caller, e.g. via
  `${aws:username}`), with the mutations MFA-conditioned:
  - `iam:ListAccessKeys`, `iam:GetAccessKeyLastUsed`, `iam:ListMFADevices`,
    `iam:SimulatePrincipalPolicy` (read; ungated)
  - `iam:CreateAccessKey`, `iam:UpdateAccessKey`, `iam:DeleteAccessKey`
    (gated on `aws:MultiFactorAuthPresent`)

Example **customer-managed** policy (not an AWS managed policy — create it yourself
and attach it to the users/group that self-rotate). Replace `<ACCOUNT_ID>`; the
`${aws:username}` variable scopes each user to their own keys:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SelfReadKeysAndSimulate",
      "Effect": "Allow",
      "Action": [
        "iam:ListAccessKeys",
        "iam:GetAccessKeyLastUsed",
        "iam:ListMFADevices",
        "iam:SimulatePrincipalPolicy"
      ],
      "Resource": "arn:aws:iam::<ACCOUNT_ID>:user/${aws:username}"
    },
    {
      "Sid": "SelfSetupMFA",
      "Effect": "Allow",
      "Action": [
        "iam:CreateVirtualMFADevice",
        "iam:EnableMFADevice",
        "iam:ResyncMFADevice"
      ],
      "Resource": "*"
    },
    {
      "Sid": "SelfRotateKeysWithMFA",
      "Effect": "Allow",
      "Action": [
        "iam:CreateAccessKey",
        "iam:UpdateAccessKey",
        "iam:DeleteAccessKey"
      ],
      "Resource": "arn:aws:iam::<ACCOUNT_ID>:user/${aws:username}",
      "Condition": { "BoolIfExists": { "aws:MultiFactorAuthPresent": "true" } }
    },
    {
      "Sid": "DenyKeyRotationWithoutMFA",
      "Effect": "Deny",
      "Action": [
        "iam:CreateAccessKey",
        "iam:UpdateAccessKey",
        "iam:DeleteAccessKey"
      ],
      "Resource": "arn:aws:iam::<ACCOUNT_ID>:user/${aws:username}",
      "Condition": { "BoolIfExists": { "aws:MultiFactorAuthPresent": "false" } }
    }
  ]
}
```

MFA setup (`SelfSetupMFA`) is **ungated** — you can't require an MFA session to create
your first MFA device (bootstrap). `CreateVirtualMFADevice` uses `Resource: "*"` because
the device name need not match the username; `EnableMFADevice`/`ResyncMFADevice` associate
it with the user.

The **explicit `Deny`** is what actually *enforces* MFA: an Allow (even a conditional
one) can't override a broad Allow from another attached policy (e.g. an admin policy that
already permits `iam:CreateAccessKey`), but a Deny always wins. Without it, a user with
admin rights can create keys without MFA, and the rotation script's `SimulatePrincipalPolicy`
check will (correctly) refuse to proceed. Scope it to the user's own keys so it doesn't
constrain their other duties.
Use `Bool` instead of `BoolIfExists` for a hard deny of any non-MFA session.
`${aws:username}` resolves only for IAM users (not assumed roles / SSO).

## Notes

- IAM allows a hard max of **2 access keys per user** — hence `--replace`.
- The secret access key is shown by AWS only once (at creation); the script writes
  it straight into the credentials file and never logs it.
