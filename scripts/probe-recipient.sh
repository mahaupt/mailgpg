#!/bin/bash
set -euo pipefail
[[ "$RUNNER_ENVIRONMENT" == github-hosted && "$RUNNER_OS" == macOS ]]
# Only rotate the disposable runner keyring after the sender and draft tests.
# Keep Bob's independent verification home separate from MailGPG's new home.
primary_secret() {
  gpg --batch --with-colons --list-secret-keys | awk -F: '/^sec:/ {primary=1} /^fpr:/ && primary {print $10; primary=0}'
}
[[ $(primary_secret) == "$ALICE_FP" ]]
[[ ! -e "$RUNNER_TEMP/alice-test-home" ]]
gpgconf --kill gpg-agent
mv "$HOME/.gnupg" "$RUNNER_TEMP/alice-test-home"
mkdir -m 700 "$HOME/.gnupg"
gpg --homedir "$BOB_HOME" --export "$ALICE_FP" | gpg --batch --import
gpg --homedir "$BOB_HOME" --batch --export-secret-keys "$BOB_FP" | gpg --batch --import
[[ $(primary_secret) == "$BOB_FP" ]]
echo "PROBE MailGPG has only Bob's private test key"
date '+%Y-%m-%d %H:%M:%S' >bob-start
