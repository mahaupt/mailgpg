"""Read the current probe message from the disposable GreenMail server."""
import email
import imaplib
import time
from email.policy import default


def find_message(client, subject):
    # IMAP SUBJECT is a substring search. Confirm the full subject and use UIDs
    # because Mail may replace a draft between the search and the fetch.
    status, data = client.uid("SEARCH", None, "UNDELETED", "SUBJECT", subject)
    if status != "OK":
        raise RuntimeError(f"IMAP SEARCH failed ({status})")
    for uid in reversed(data[0].split()):
        status, parts = client.uid("FETCH", uid, "(BODY.PEEK[])")
        if status != "OK":
            raise RuntimeError(f"IMAP FETCH failed ({status})")
        for part in parts:
            if isinstance(part, tuple):
                raw = part[1]
                if email.message_from_bytes(raw, policy=default)["Subject"] == subject:
                    return raw
    return None


def wait_for_message(client, mailbox, subject):
    start = time.monotonic()
    deadline = start + 45
    previous = None
    while time.monotonic() < deadline:
        status, data = client.select(mailbox, readonly=True)
        count = int(data[0]) if status == "OK" else None
        elapsed = time.monotonic() - start
        if (status, count) != previous:
            print(f"PROBE IMAP {mailbox} status={status} count={count} elapsed={elapsed:.1f}s", flush=True)
            previous = status, count
        if count:
            raw = find_message(client, subject)
            if raw is not None:
                print(f"PROBE IMAP {mailbox} matched after {time.monotonic() - start:.1f}s", flush=True)
                return raw
        time.sleep(max(0, min(1, deadline - time.monotonic())))
    raise TimeoutError(f"No matching IMAP message in {mailbox} after {time.monotonic() - start:.1f}s "
                       f"(status={status}, count={count})")


def receive(user, mailbox, subject):
    with imaplib.IMAP4("127.0.0.1", 3143, timeout=5) as client:
        client.login(user, "probe-only")
        return wait_for_message(client, mailbox, subject)
