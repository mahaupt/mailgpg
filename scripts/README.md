# Apple Mail E2E

The [workflow](../.github/workflows/mail-ui-probe.yml) checks out the pull request head
SHA for both the app and these test scripts. A manual run uses the selected revision.
The job summary records the tested SHA. New commits cancel older runs of the same PR.

Use a disposable GitHub-hosted macOS runner. The scripts drive the logged-in desktop,
install an ad hoc Debug app, configure Mail and trust a temporary TLS certificate
for 127.0.0.1. They generate synthetic identities and use a loopback GreenMail server.
Do not run them on a personal desktop or with release credentials.

The first build supplies the extension's CodeDirectory hash. The second compiles
a temporary Debug-only helper requirement matching that hash and the extension ID.
The script restores the listener, checks the working tree and verifies the final
extension against the same requirement. Changes to the listener may require updating
the exact source anchors in the build script. Release signing is independent of this job.

Before account setup, GreenMail creates an empty Drafts mailbox for Alice.
The probe subscribes to it and verifies that it is empty. Mail must save the
actual draft. The probe uses a unique subject for each run. It polls Drafts and Bob's inbox
once per second for up to 45 seconds each, checking the exact subject. If the
draft is still pending after 15 seconds, it saves the same compose window once
more. Missing drafts still fail the test. The relay logs IMAP command names
including CREATE and APPEND without recording message contents.

Run the offline polling tests with `python3 -B scripts/test_probe_imap.py`.

Alice sends signed and encrypted mail to Bob. An independent GnuPG check
fetches the delivery from Bob's IMAP inbox, checks the decryption key and
Alice's signature, then compares the message text and exact CSV bytes.
While Alice's key is available, the test also opens and closes one prepared
encrypted draft with an attachment for #28.

MailGPG encrypts to the sender as well. To rule out decryption with Alice's
key, the test stops her GnuPG agent and sets her test home aside. It checks
that Bob holds the only private key in the new MailGPG keyring. Alice's public
key remains available for signature verification.

The test then adds Bob as a second IMAP account in Apple Mail. It opens the
original delivery and requires one message reader to show the signed and
encrypted header, the extension decode indicator, the body and probe.csv.
A new helper decryption must appear in the log after the key change.

Mail may save readable drafts even with encryption enabled. The workflow reports
that known behavior as a warning and verifies encryption separately on delivery.
