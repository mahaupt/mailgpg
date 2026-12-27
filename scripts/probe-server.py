"""Loopback-only TLS endpoints for GreenMail. Never log client data."""
import asyncio
import os
import imaplib
import smtplib
import ssl
import time
from email.message import EmailMessage

HOST = "127.0.0.1"
MARKER = "ProbeInbox76231"


def seed():
    msg = EmailMessage()
    msg["From"] = "bob@probe.test"
    msg["To"] = "alice@probe.test"
    msg["Subject"] = MARKER
    msg["Message-ID"] = "<76231@probe.test>"
    msg.set_content("Test mail for the disposable runner.")
    for _ in range(20):
        try:
            with imaplib.IMAP4(HOST, 3143) as imap:
                imap.login("alice", "probe-only")
            break
        except (ConnectionRefusedError, imaplib.IMAP4.error):
            time.sleep(0.5)
    else:
        raise RuntimeError("GreenMail did not initialize the account")
    with smtplib.SMTP(HOST, 3025, timeout=5) as smtp:
        smtp.send_message(msg)
    with imaplib.IMAP4(HOST, 3143) as imap:
        imap.login("alice", "probe-only")
        # Mail may save locally while the new account is still discovering
        # its mailboxes. Prepare only the folder, never the draft itself.
        if imap.create("Drafts")[0] != "OK" or imap.subscribe("Drafts")[0] != "OK":
            raise RuntimeError("Could not prepare Alice's Drafts mailbox")
        if imap.select("Drafts", readonly=True) != ("OK", [b"0"]):
            raise RuntimeError("Expected an empty, selectable Drafts mailbox")
        print("PROBE empty Drafts mailbox ready")
        assert imap.select()[1] == [b"1"]
    print("PROBE fixture delivered via SMTP and checked via IMAP")


async def connect(reader, writer):
    port = writer.get_extra_info("sockname")[1]
    imap = port in (143, 993)
    print("PROBE connected", port)
    upstream, server = await asyncio.open_connection(HOST, 3143 if imap else 3025)

    closing = asyncio.Event()
    async def forward(source, dest, inbound):
        tail = b""
        try:
            while chunk := await source.read(16384):
                if not inbound and imap:
                    tokens = chunk.split(maxsplit=2)
                    if len(tokens) > 1 and tokens[1].upper() in b"LOGIN AUTHENTICATE NOOP UID FETCH APPEND CREATE SELECT EXAMINE IDLE LOGOUT LIST CAPABILITY STATUS ID NAMESPACE ENABLE".split():
                        print("PROBE IMAP", tokens[1].upper().decode())
                if closing.is_set() or dest.is_closing():
                    break
                dest.write(chunk)
                await dest.drain()
                if inbound and imap and MARKER.encode() in tail + chunk:
                    print("PROBE Mail fetched fixture")
                    open("fetched", "w").close()
                tail = chunk[-32:]
        except (ConnectionResetError, BrokenPipeError):
            if not (closing.is_set() or dest.is_closing()):
                raise
        finally:
            closing.set()
            # GreenMail can close immediately after its final response. Allow
            # Mail to finish writing before initiating TLS close_notify.
            if dest.can_write_eof() and not dest.is_closing():
                dest.write_eof()

    pending = {asyncio.create_task(forward(reader, server, False)),
               asyncio.create_task(forward(upstream, writer, True))}
    try:
        _, remaining = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
        if remaining:
            await asyncio.wait(remaining, timeout=3)
        for task in pending:
            if task.done():
                task.result()
    finally:
        for task in pending:
            task.cancel()
        server.close()
        writer.close()


async def main():
    seed()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain("cert.pem", "key.pem")
    servers = [await asyncio.start_server(connect, HOST, port, ssl=tls if port in (993, 465) else None)
               for port in (993, 465)]
    os.setgroups([])
    os.setgid(int(os.environ["SUDO_GID"]))
    os.setuid(int(os.environ["SUDO_UID"]))
    print("PROBE ready")
    await asyncio.gather(*(s.serve_forever() for s in servers))


asyncio.run(main())
