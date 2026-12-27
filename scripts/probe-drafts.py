"""Record Mail's real save and prepare an encrypted IMAP draft for UI probes."""
import email
import imaplib
import os
import subprocess
import sys
import time
from email.message import EmailMessage
from email.policy import SMTP
from email.utils import formatdate, make_msgid
from pathlib import Path


def encrypted_draft():
    inner = EmailMessage(policy=SMTP)
    inner.set_content("PrivateMarker28")
    inner.add_attachment(Path("probe.csv").read_bytes(), maintype="text",
                         subtype="csv", filename="probe.csv")
    cipher = subprocess.run(["gpg", "--batch", "--armor", "--encrypt", "-r", os.environ["ALICE_FP"]],
                            input=inner.as_bytes(), capture_output=True, check=True).stdout
    msg = EmailMessage(policy=SMTP)
    msg["From"] = "Alice Probe <alice@probe.test>"
    msg["To"] = "Bob Probe <bob@probe.test>"
    msg["Subject"] = "DraftProbe28"
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain="probe.test")
    msg["MIME-Version"] = "1.0"
    msg.set_type("multipart/encrypted")
    msg.set_param("protocol", "application/pgp-encrypted")
    for kind, data in [("application/pgp-encrypted", "Version: 1"), ("application/octet-stream", cipher.decode())]:
        part = EmailMessage(policy=SMTP)
        part.set_type(kind)
        part.set_payload(data)
        msg.attach(part)
    return msg.as_bytes()


with imaplib.IMAP4("127.0.0.1", 3143) as client:
    client.login("alice", "probe-only")
    if sys.argv[1] == "save":
        for _ in range(10):
            if client.select("Drafts", readonly=True)[0] == "OK":
                ids = client.search(None, "ALL")[1][0].split()
                if ids:
                    raw = client.fetch(ids[-1], "(RFC822)")[1][0][1]
                    msg = email.message_from_bytes(raw, policy=SMTP)
                    parts = [p.get_payload(decode=True) for p in msg.walk() if not p.is_multipart()]
                    print("PROBE saved draft", msg.get_content_type(),
                          "body readable", any(b"ProbeBody76231" in p for p in parts),
                          "CSV readable", Path("probe.csv").read_bytes() in parts)
                    if any(b"ProbeBody76231" in p for p in parts):
                        print("::warning::The saved draft contains readable message text")
                    break
            time.sleep(1)
        else:
            raise RuntimeError("No IMAP draft")
    elif sys.argv[1] == "seed":
        result = client.append("Drafts", r"(\Draft)", None, encrypted_draft())
        if result[0] != "OK":
            raise RuntimeError("Could not append draft")
    else:
        raise ValueError("Expected save or seed")
