"""Record Mail's real save and prepare two encrypted IMAP drafts for UI probes."""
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


def encrypted_draft(number):
    inner = EmailMessage(policy=SMTP)
    inner.set_content("PrivateMarker" + number)
    if number == "28":
        inner.add_attachment(Path("probe.csv").read_bytes(), maintype="text",
                             subtype="csv", filename="probe.csv")
    cipher = subprocess.run(["gpg", "--batch", "--armor", "--encrypt", "-r", os.environ["ALICE_FP"]],
                            input=inner.as_bytes(), capture_output=True, check=True).stdout
    msg = EmailMessage(policy=SMTP)
    msg["From"] = "Alice Probe <alice@probe.test>"
    msg["To"] = "Bob Probe <bob@probe.test>"
    msg["Subject"] = "DraftProbe" + number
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
                    break
            time.sleep(1)
        else:
            print("PROBE no IMAP draft", client.list())
    elif sys.argv[1] == "check":
        client.select("Drafts", readonly=True)
        ids = client.search(None, "SUBJECT", "DraftProbe29")[1][0].split()
        if not ids:
            raise RuntimeError("Missing draft 29")
        for num in ids:
            raw = client.fetch(num, "(RFC822)")[1][0][1]
            msg = email.message_from_bytes(raw, policy=SMTP)
            if msg.get_content_type() != "multipart/encrypted" or b"PrivateMarker29" in raw:
                raise RuntimeError("Unedited draft lost protection")
        print("PROBE server draft 29 remains encrypted")
    else:
        for number in ("29", "28"):
            result = client.append("Drafts", r"(\Draft)", None, encrypted_draft(number))
            print("PROBE IMAP append", number, result)
            if result[0] != "OK":
                raise RuntimeError("Could not append draft")
