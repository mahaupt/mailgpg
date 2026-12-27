#!/bin/bash
set -euo pipefail
[[ "$RUNNER_ENVIRONMENT" == github-hosted && "$RUNNER_OS" == macOS ]]
cd "$(mktemp -d)"
curl -fsSL https://repo.maven.apache.org/maven2/com/icegreen/greenmail-standalone/2.1.3/greenmail-standalone-2.1.3.jar -o greenmail.jar
echo '9457fdaf45ded6c87bf84a321a5ced4b4b5e72b1d03686b778df381378afc4c8  greenmail.jar' | shasum -a 256 -c -
java -Dgreenmail.setup.test.all -Dgreenmail.hostname=127.0.0.1 -Dgreenmail.users=alice:probe-only@probe.test -jar greenmail.jar >gm.log 2>&1 &
gm=$!
trap 'kill "$gm" ${server:-} || true; cat server.log 2>/dev/null || true' EXIT

# Temporary test certificate for a single loopback address on this disposable VM.
"$(brew --prefix openssl@3)/bin/openssl" req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=127.0.0.1' -addext 'subjectAltName=IP:127.0.0.1' -addext 'extendedKeyUsage=serverAuth' -keyout key.pem -out cert.pem 2>/dev/null
sudo security add-trusted-cert -d -r trustRoot -p ssl -s 127.0.0.1 -k /Library/Keychains/System.keychain cert.pem
sudo "$(command -v python3)" -I -u "$GITHUB_WORKSPACE/scripts/probe-server.py" >server.log 2>&1 &
server=$!
for i in {1..20}; do
  if ! sudo kill -0 "$server" 2>/dev/null; then wait "$server"; fi
  if grep -q 'PROBE ready' server.log; then break; fi
  sleep 1
done
grep 'PROBE ready' server.log
swift "$GITHUB_WORKSPACE/scripts/MailUIProbe.swift"
test -f fetched
pluginkit -m -v -i com.mahaupt.MailGPG.MailGPGExtension
pgrep -fl 'MailGPGExtension.appex/Contents/MacOS/MailGPGExtension'
python3 - <<'PY'
import imaplib, time, email
from email.policy import default
with imaplib.IMAP4("127.0.0.1", 3143) as client:
    client.login("alice", "probe-only")
    for _ in range(15):
        client.select("INBOX", readonly=True)
        for num in client.search(None, "SUBJECT", "ProbeOutbound76231")[1][0].split():
            msg = email.message_from_bytes(client.fetch(num, "(RFC822)")[1][0][1], policy=default)
            if msg["Subject"] == "ProbeOutbound76231" and "ProbeBody76231" in msg.get_body().get_content():
                print("PROBE SMTP self delivery verified via IMAP")
                exit(0)
        time.sleep(1)
raise SystemExit("Local test message missing")
PY
if grep -q 'Traceback' server.log; then
  echo '::error::Local mail relay raised an exception'
  exit 1
fi
