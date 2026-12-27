import os
import email
import imaplib
import subprocess
import time
from email.policy import default
from pathlib import Path


def receive():
    with imaplib.IMAP4("127.0.0.1", 3143) as client:
        client.login("bob", "probe-only")
        for _ in range(25):
            client.select("INBOX", readonly=True)
            nums = client.search(None, "ALL")[1][0].split()
            if nums:
                return client.fetch(nums[-1], "(RFC822)")[1][0][1]
            time.sleep(1)
    raise RuntimeError("Bob received no message")


raw = receive()
outer = email.message_from_bytes(raw, policy=default)
print("PROBE received", outer.get_content_type())
if outer.get_content_type() != "multipart/encrypted" or b"ProbeBody76231" in raw:
    raise RuntimeError("Missing encryption or cleartext exposed")
cipher = outer.get_payload(1).get_payload(decode=True)
result = subprocess.run(["gpg", "--homedir", os.environ["BOB_HOME"], "--batch", "--status-fd", "2",
                         "--decrypt"], input=cipher, capture_output=True, check=True)
status = result.stderr.decode().splitlines()
# GnuPG reports the encryption subkey followed by its primary fingerprint.
if not any(fields[:2] == ["[GNUPG:]", "DECRYPTION_KEY"] and len(fields) >= 4
           and fields[3] == os.environ["BOB_FP"] for fields in map(str.split, status)):
    raise RuntimeError("Independent decryption did not use Bob's key")
for keyword in ["DECRYPTION_OKAY", "VALIDSIG " + os.environ["ALICE_FP"] + " "]:
    if not any(line.startswith("[GNUPG:] " + keyword) for line in status):
        raise RuntimeError("Missing " + keyword)
print("PROBE Bob decrypted and verified Alice's signature")
inner = email.message_from_bytes(result.stdout, policy=default)
if "ProbeBody76231" not in inner.get_body().get_content():
    raise RuntimeError("Body mismatch")
if not any(part.get_payload(decode=True) == Path("probe.csv").read_bytes()
           for part in inner.walk() if part.get_filename() == "probe.csv"):
    raise RuntimeError("CSV mismatch")
print("PROBE body and attachment verified")
