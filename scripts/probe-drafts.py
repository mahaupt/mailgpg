"""Record Mail's real save and prepare an encrypted IMAP draft for UI probes."""
import email
import imaplib
import os
import subprocess
import sys
from email.message import EmailMessage
from email.policy import SMTP
from email.utils import formatdate, make_msgid
from pathlib import Path

from probe_imap import receive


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


if sys.argv[1] == "save":
    raw = receive("alice", "Drafts", sys.argv[2])
    msg = email.message_from_bytes(raw, policy=SMTP)
    parts = [p.get_payload(decode=True) for p in msg.walk() if not p.is_multipart()]
    readable = any(b"ProbeBody76231" in p for p in parts)
    print("PROBE saved draft", msg.get_content_type(), "body readable", readable,
          "CSV readable", Path("probe.csv").read_bytes() in parts)
    if readable:
        print("::warning::The saved draft contains readable message text")
elif sys.argv[1] == "seed":
    with imaplib.IMAP4("127.0.0.1", 3143, timeout=5) as client:
        client.login("alice", "probe-only")
        result = client.append("Drafts", r"(\Draft)", None, encrypted_draft())
        if result[0] != "OK":
            raise RuntimeError("Could not append draft")
else:
    raise ValueError("Expected save or seed")
