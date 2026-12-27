#!/bin/bash
set -euo pipefail
[[ "$RUNNER_ENVIRONMENT" == github-hosted && "$RUNNER_OS" == macOS ]]
command -v gpg || HOMEBREW_NO_AUTO_UPDATE=1 brew install gnupg
# The signed helper uses the default home in the disposable runner account.
alice="$HOME/.gnupg"
bob=$(mktemp -d /tmp/bob.XXXXXXXX)
mkdir -p "$alice"
chmod 700 "$alice"
create_key() {
  local home=$1 name=$2 fp
  gpg --homedir "$home" --batch --passphrase '' --quick-generate-key "$name" ed25519 sign 1d
  fp=$(gpg --homedir "$home" --with-colons --list-secret-keys "$name" | awk -F: '/^fpr:/ {print $10; exit}')
  gpg --homedir "$home" --batch --passphrase '' --quick-add-key "$fp" cv25519 encr 1d
  echo "$fp"
}
a=$(create_key "$alice" 'Alice Probe <alice@probe.test>')
b=$(create_key "$bob" 'Bob Probe <bob@probe.test>')
gpg --homedir "$bob" --export "$b" | gpg --batch --import
gpg --export "$a" | gpg --homedir "$bob" --batch --import
printf 'BOB_HOME=%s\nALICE_FP=%s\nBOB_FP=%s\n' "$bob" "$a" "$b" >> "$GITHUB_ENV"
