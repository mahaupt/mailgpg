#!/bin/bash
set -euo pipefail
[[ "$RUNNER_ENVIRONMENT" == github-hosted && "$RUNNER_OS" == macOS ]]
cd "$(mktemp -d)"
curl -fsSL https://repo.maven.apache.org/maven2/com/icegreen/greenmail-standalone/2.1.3/greenmail-standalone-2.1.3.jar -o greenmail.jar
echo '9457fdaf45ded6c87bf84a321a5ced4b4b5e72b1d03686b778df381378afc4c8  greenmail.jar' | shasum -a 256 -c -
java -Dgreenmail.setup.test.all -Dgreenmail.hostname=127.0.0.1 -Dgreenmail.users=alice:probe-only@probe.test,bob:probe-only@probe.test -jar greenmail.jar >gm.log 2>&1 &
gm=$!
helper_log() {
  /usr/bin/log show --last 7m --info --style compact --predicate 'process == "MailGPG" OR process == "MailGPGExtension"' \
    | grep -Ei 'signAndEncrypt: invoking|encode called|decrypt: reconstructed' || true
}
cleanup() {
  helper_log
  kill "$gm" ${server:-} 2>/dev/null || true
  cat server.log 2>/dev/null || true
}
trap cleanup EXIT

# Temporary test certificate for a single loopback address on this disposable VM.
"$(brew --prefix openssl@3)/bin/openssl" req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=127.0.0.1' -addext 'subjectAltName=IP:127.0.0.1' -addext 'extendedKeyUsage=serverAuth' -keyout key.pem -out cert.pem 2>/dev/null
sudo security add-trusted-cert -d -r trustRoot -p ssl -s 127.0.0.1 -k /Library/Keychains/System.keychain cert.pem
sudo "$(command -v python3)" -I -u "$PROBE_ROOT/scripts/probe-server.py" >server.log 2>&1 &
server=$!
for i in {1..20}; do
  if ! sudo kill -0 "$server" 2>/dev/null; then wait "$server"; fi
  if grep -q 'PROBE ready' server.log; then break; fi
  sleep 1
done
grep 'PROBE ready' server.log
launchctl print gui/$(id -u)/com.mahaupt.mailgpg | grep 'state = running' || echo '::warning::Helper not running, continuing UI checks'
swift "$PROBE_ROOT/scripts/MailUIProbe.swift"
test -f fetched
helper_log >helper.log
grep 'MailGPGExtension.*encode called' helper.log
grep 'MailGPG\[.*signAndEncrypt: invoking' helper.log
pluginkit -m -v -i com.mahaupt.MailGPG.MailGPGExtension
pgrep -fl 'MailGPGExtension.appex/Contents/MacOS/MailGPGExtension'
if grep -q 'Traceback' server.log; then
  echo '::error::Local mail relay raised an exception'
  exit 1
fi
# Exclude earlier decryptions of Alice's Sent copy and the #28 draft.
/usr/bin/log show --start "$(cat bob-start)" --style compact --info \
  --predicate 'process == "MailGPG"' | grep 'decrypt: reconstructed'
echo "PROBE MailGPG decrypted with Bob's private key"
