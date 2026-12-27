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
        assert imap.select()[1] == [b"1"]
    print("PROBE fixture delivered via SMTP and checked via IMAP")


async def connect(reader, writer):
    port = writer.get_extra_info("sockname")[1]
    imap = port in (143, 993)
    print("PROBE connected", port)
    upstream, server = await asyncio.open_connection(HOST, 3143 if imap else 3025)

    async def forward(source, dest, inbound):
        tail = b""
        try:
            while chunk := await source.read(16384):
                if not inbound and imap:
                    tokens = chunk.split(maxsplit=2)
                    if len(tokens) > 1 and tokens[1].upper() in b"LOGIN AUTHENTICATE NOOP UID FETCH SELECT EXAMINE IDLE LOGOUT LIST CAPABILITY STATUS ID NAMESPACE ENABLE".split():
                        print("PROBE IMAP", tokens[1].upper().decode())
                dest.write(chunk)
                await dest.drain()
                if inbound and imap and MARKER.encode() in tail + chunk:
                    print("PROBE Mail fetched fixture")
                    open("fetched", "w").close()
                tail = chunk[-32:]
        finally:
            dest.close()

    await asyncio.gather(forward(reader, server, False), forward(upstream, writer, True))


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
