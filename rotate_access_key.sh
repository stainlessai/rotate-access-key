#!/usr/bin/env bash
#
# rotate_access_key.sh — self-service AWS access key rotation (MFA-gated).
#
# Flow: prompt MFA code -> get an MFA session -> create a new key ->
# install it into ~/.aws/credentials -> verify it works -> deactivate &
# delete the old key. Requires the SelfManageAccessKeysMFA policy
# (iam:ListAccessKeys/CreateAccessKey/UpdateAccessKey/DeleteAccessKey on the
# caller) plus iam:ListMFADevices, and iam:SimulatePrincipalPolicy for the
# MFA-enforcement check. All IAM mutations run under the MFA session.
#
# Usage:  ./rotate_access_key.sh [--dry-run] [--replace] [aws-profile]
#         (default profile: "default")
#
#   --dry-run   Validate everything that can be checked read-only — profile,
#               IAM user, MFA device, MFA code (acquires a real MFA session),
#               and the 2-key limit — but create NO key and change NOTHING.
#   --replace   If already at the 2-key limit, free a slot instead of aborting:
#               delete an Inactive key if one exists, else delete the current
#               profile key first (delete-first; gives up the safety window).
#
set -euo pipefail

PROFILE="default"
DRY_RUN=0
REPLACE=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --replace) REPLACE=1 ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    -*) echo "unknown option: $arg" >&2; exit 2 ;;
    *) PROFILE="$arg" ;;
  esac
done
CRED_FILE="${AWS_SHARED_CREDENTIALS_FILE:-$HOME/.aws/credentials}"

die() { echo "ERROR: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "missing dependency: $1"; }
need aws
need jq

_backup_creds() {
  [ -f "$CRED_FILE" ] || return 0
  local b="${CRED_FILE}.bak.$(date +%Y%m%d%H%M%S)"
  cp "$CRED_FILE" "$b" && chmod 600 "$b" && echo ">> Backed up credentials to $b"
}

# Remove any aws_session_token line from the [PROFILE] section of the creds file.
# A lingering token (from a prior MFA session or a failed run) gets used to sign
# requests and overrides the profile's real key — so we delete the line, not blank it.
_strip_session_token() {
  local prof="$1" f="$CRED_FILE" tmp
  [ -f "$f" ] || return 0
  tmp="$(mktemp)"
  awk -v p="[$prof]" '
    /^\[/ { insec = ($0 == p) }
    insec && $0 ~ /^[[:space:]]*aws_session_token[[:space:]]*=/ { next }
    { print }
  ' "$f" > "$tmp" && cat "$tmp" > "$f"
  rm -f "$tmp"
  chmod 600 "$f" 2>/dev/null || true
}

[ "$DRY_RUN" -eq 1 ] && echo ">> DRY RUN — validating only, nothing will be changed."
echo ">> Rotating access key for profile: $PROFILE"

# --- Identify the current (old) key and the caller ----------------------------
OLD_KEY="$(aws configure get aws_access_key_id --profile "$PROFILE" 2>/dev/null || true)"
[ -n "$OLD_KEY" ] || die "no aws_access_key_id configured for profile '$PROFILE'"

# A stale aws_session_token in the profile will be used to sign the calls below and
# override the real key — clear it up front (it is never valid for this flow).
STALE_TOKEN="$(aws configure get aws_session_token --profile "$PROFILE" 2>/dev/null || true)"
if [ -n "$STALE_TOKEN" ]; then
  if [ "$DRY_RUN" -eq 1 ]; then
    echo ">> WARNING: profile '$PROFILE' has a stale aws_session_token — remove it before a real run (it can break signing)."
  else
    echo ">> Clearing stale aws_session_token from profile '$PROFILE'..."
    _backup_creds
    _strip_session_token "$PROFILE"
  fi
fi

CALLER_ARN="$(aws sts get-caller-identity --profile "$PROFILE" --query Arn --output text)"
case "$CALLER_ARN" in
  *:user/*) : ;;
  *) die "caller is not an IAM user ($CALLER_ARN); this script rotates IAM-user keys only" ;;
esac
USER_NAME="${CALLER_ARN##*/}"           # strip any path prefix
ACCOUNT_ID="$(aws sts get-caller-identity --profile "$PROFILE" --query Account --output text)"
echo ">> IAM user: $USER_NAME (account $ACCOUNT_ID)"
echo ">> Current key: $OLD_KEY"
USER_ARN="arn:aws:iam::${ACCOUNT_ID}:user/${USER_NAME}"

# --- Confirm the policy actually REQUIRES MFA for key rotation ----------------
# Simulate iam:CreateAccessKey with MFA absent. If it's still allowed, the MFA
# gate isn't in effect -> refuse (this script exists to exercise an MFA-gated
# control). Non-fatal only if we lack permission to simulate.
echo ">> Checking that MFA is enforced for key rotation..."
sim() {
  aws iam simulate-principal-policy \
    --policy-source-arn "$CALLER_ARN" \
    --action-names iam:CreateAccessKey \
    --resource-arns "$USER_ARN" \
    --context-entries "ContextKeyName=aws:MultiFactorAuthPresent,ContextKeyValues=$1,ContextKeyType=boolean" \
    --query 'EvaluationResults[0].EvalDecision' --output text --profile "$PROFILE" 2>/dev/null || echo UNKNOWN
}
case "$(sim false)" in
  allowed)
    die "MFA is NOT required for iam:CreateAccessKey (allowed without MFA). Refusing to proceed — add the MFA condition to the policy first." ;;
  UNKNOWN)
    echo ">> WARNING: cannot simulate policy (iam:SimulatePrincipalPolicy not permitted?); unable to confirm MFA enforcement — continuing." ;;
  *)  # denied without MFA — confirm it's truly MFA-gated (allowed WITH MFA), not a blanket deny
    if [ "$(sim true)" = "allowed" ]; then
      echo ">> OK: rotation is MFA-gated (denied without MFA, allowed with)."
    else
      die "iam:CreateAccessKey is denied even WITH MFA — you lack rotation permission; nothing to do."
    fi ;;
esac

# --- Resolve the MFA device ---------------------------------------------------
MFA_SERIAL="$(aws iam list-mfa-devices --user-name "$USER_NAME" --profile "$PROFILE" \
  --query 'MFADevices[0].SerialNumber' --output text 2>/dev/null || true)"
if [ -z "$MFA_SERIAL" ] || [ "$MFA_SERIAL" = "None" ]; then
  die "no MFA device found for $USER_NAME — enroll one before rotating (MFA is required)"
fi
echo ">> MFA device: $MFA_SERIAL"

# --- Get an MFA session (temp creds that satisfy MultiFactorAuthPresent) ------
read -r -p ">> Enter current MFA code: " MFA_CODE
[ -n "$MFA_CODE" ] || die "no MFA code entered"

SESSION_JSON="$(aws sts get-session-token \
  --serial-number "$MFA_SERIAL" --token-code "$MFA_CODE" \
  --duration-seconds 900 --profile "$PROFILE" --output json)" \
  || die "get-session-token failed (bad code, or expired?)"

export AWS_ACCESS_KEY_ID="$(jq -r .Credentials.AccessKeyId     <<<"$SESSION_JSON")"
export AWS_SECRET_ACCESS_KEY="$(jq -r .Credentials.SecretAccessKey <<<"$SESSION_JSON")"
export AWS_SESSION_TOKEN="$(jq -r .Credentials.SessionToken    <<<"$SESSION_JSON")"
# From here on, aws calls WITHOUT --profile use the MFA session env creds.
cleanup() { unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN; }
trap cleanup EXIT
echo ">> MFA session acquired."

# --- 2-key limit: decide whether/how to free a slot (no deletion yet) ---------
KEYS_JSON="$(aws iam list-access-keys --user-name "$USER_NAME" --output json)"
KEY_COUNT="$(jq '.AccessKeyMetadata | length' <<<"$KEYS_JSON")"
VICTIM=""         # key to delete to free a slot, when at the limit
DELETED_OLD=0     # set if the slot-freeing victim IS the current profile key
if [ "$KEY_COUNT" -ge 2 ]; then
  echo ">> At the 2-key limit (AWS hard max):"
  jq -r '.AccessKeyMetadata[] | "     \(.AccessKeyId)  \(.Status)  created \(.CreateDate)"' <<<"$KEYS_JSON"
  if [ "$REPLACE" -ne 1 ]; then
    die "cannot create a 3rd key. Re-run with --replace to free a slot (prefers an Inactive key, else the current profile key), or delete one manually."
  fi
  # Prefer an Inactive key as the victim (safest); else fall back to the current profile key.
  VICTIM="$(jq -r '[.AccessKeyMetadata[] | select(.Status=="Inactive")][0].AccessKeyId // empty' <<<"$KEYS_JSON")"
  if [ -n "$VICTIM" ]; then
    echo ">> --replace: will free a slot by deleting INACTIVE key $VICTIM."
  elif jq -e --arg k "$OLD_KEY" '.AccessKeyMetadata[]|select(.AccessKeyId==$k)' <<<"$KEYS_JSON" >/dev/null; then
    VICTIM="$OLD_KEY"
    echo ">> --replace: both keys active — will free a slot by deleting the current profile key $OLD_KEY FIRST (gives up the create-then-verify safety window)."
  else
    die "--replace: both keys active and neither is the current profile key ($OLD_KEY); refusing to guess which to delete — remove one manually."
  fi
  [ "$VICTIM" = "$OLD_KEY" ] && DELETED_OLD=1
fi

# --- Dry run stops here: everything above was read-only / validation ----------
if [ "$DRY_RUN" -eq 1 ]; then
  echo ">> DRY RUN OK — MFA validated and a session was acquired."
  [ -n "$VICTIM" ] && echo ">> Would: delete key $VICTIM first to free a slot."
  echo ">> Would: create a new key, install it into profile '$PROFILE' (backing up $CRED_FILE), verify it,"
  if [ "$DELETED_OLD" -eq 1 ]; then
    echo ">>        (old key $OLD_KEY already freed above, so no further delete)."
  else
    echo ">>        then deactivate + delete old key $OLD_KEY."
  fi
  echo ">> No changes made."
  exit 0
fi

# --- Free a slot if needed (real run) -----------------------------------------
if [ -n "$VICTIM" ]; then
  echo ">> Deactivating $VICTIM..."
  aws iam update-access-key --access-key-id "$VICTIM" --status Inactive --user-name "$USER_NAME"
  echo ">> Deleting $VICTIM to free a slot..."
  aws iam delete-access-key --access-key-id "$VICTIM" --user-name "$USER_NAME"
fi

# --- Create the new key -------------------------------------------------------
echo ">> Creating new access key..."
NEW_JSON="$(aws iam create-access-key --user-name "$USER_NAME" --output json)"
NEW_KEY="$(jq -r .AccessKey.AccessKeyId     <<<"$NEW_JSON")"
NEW_SECRET="$(jq -r .AccessKey.SecretAccessKey <<<"$NEW_JSON")"
echo ">> New key: $NEW_KEY"

# --- Back up and install the new creds ---------------------------------------
_backup_creds
aws configure set aws_access_key_id     "$NEW_KEY"    --profile "$PROFILE"
aws configure set aws_secret_access_key "$NEW_SECRET" --profile "$PROFILE"
# Remove (not blank) any session-token line so it can't override the new key.
_strip_session_token "$PROFILE"
echo ">> Installed new key into profile '$PROFILE'."

# --- Verify the new key works (eventual consistency: retry) -------------------
# Run WITHOUT the exported MFA-session creds so this truly tests the profile's new key.
echo ">> Verifying new key..."
OK=""
for i in 1 2 3 4 5; do
  if env -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY -u AWS_SESSION_TOKEN \
       aws sts get-caller-identity --profile "$PROFILE" >/dev/null 2>&1; then OK=1; break; fi
  sleep 2
done
if [ -z "$OK" ]; then
  if [ "$DELETED_OLD" -eq 1 ]; then
    die "new key did not verify AND the old profile key was already deleted to free a slot. Use the still-valid MFA session to re-run, or create a key from the console; restore $BACKUP if needed."
  fi
  die "new key did not verify — OLD KEY LEFT ACTIVE. Restore from backup if needed; investigate before retrying."
fi

# --- Retire the old key (deactivate, then delete) -----------------------------
if [ "$DELETED_OLD" -eq 1 ]; then
  echo ">> Old profile key $OLD_KEY was already deleted to free a slot — nothing to retire."
else
  echo ">> Deactivating old key $OLD_KEY..."
  aws iam update-access-key --access-key-id "$OLD_KEY" --status Inactive --user-name "$USER_NAME"
  echo ">> Deleting old key $OLD_KEY..."
  aws iam delete-access-key --access-key-id "$OLD_KEY" --user-name "$USER_NAME"
fi

echo ">> Done. Active key is now $NEW_KEY for profile '$PROFILE'."
