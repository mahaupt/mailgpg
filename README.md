# MailGPG
![MailGPG Preview](https://github.com/mahaupt/mailgpg/blob/main/mailgpg.png?raw=true)

Native macOS Mail extension for OpenPGP — sign, encrypt, and decrypt emails using your local GPG installation, directly in Apple Mail.

> [!WARNING]
> **MailGPG does not encrypt auto-saved drafts**, even when you enable OpenPGP encryption in the compose window. If Apple Mail saves drafts on the server, your email provider may be able to read the message and attachments before you send it.
>
> Before composing sensitive messages, go to **Mail → Settings → Accounts**, select the account, then choose **Mailbox Behaviors → Drafts Mailbox → On My Mac** if available. Repeat for each account. This keeps future drafts local and does not protect copies already uploaded.

## Requirements

- macOS 14 Sonoma or later
- Apple Mail
- [GnuPG](https://gnupg.org) (`brew install gnupg`)
- [pinentry-mac](https://github.com/GPGTools/pinentry) (`brew install pinentry-mac`)

## Installation

```bash
brew install --cask mahaupt/mailgpg/mailgpg
```

Open **MailGPG.app** once after installation and every upgrade to register and
start its background helper. The app closes without opening a window; the
helper continues running in the background. If macOS asks, allow MailGPG in
**System Settings → General → Login Items**.

Then enable the extension:
**Mail → Settings → Extensions → MailGPG ✓**

Restart Mail if it was already open.

### First-time setup

MailGPG requires `pinentry-mac` to prompt for your key passphrase. Since the host app runs as a background service (no terminal), GPG's default curses-based pinentry will not work and signing/decryption will fail.

Open a new compose window in Mail, click the MailGPG panel, and open **Diagnostics**. If pinentry is not configured correctly, a warning will appear with a one-click **Fix** button that configures `pinentry-mac` automatically.

Alternatively, add this line to `~/.gnupg/gpg-agent.conf` manually (use `/usr/local/bin/pinentry-mac` on Intel Macs):
```
pinentry-program /opt/homebrew/bin/pinentry-mac
```
Then restart the agent: `gpgconf --kill gpg-agent`

If you do not have a private key yet, create one with GnuPG:
[How to create a new GPG key](https://docs.github.com/en/authentication/managing-commit-signature-verification/generating-a-new-gpg-key)

## Features

- **PGP/MIME** compliant (RFC 3156) — tested compatible with Thunderbird, Proton Mail, and Mailvelope
- **Sign** outgoing emails with your private key
- **Sender keys** — in **Manage Keys → My Keys**, choose a signing key and a sent copy encryption key for each sender address. Existing address choices apply to both until you change them. Automatic selection considers only keys that support the requested operation. It uses a unique match or a matching default. If a saved choice becomes unavailable, select a replacement or switch that operation to Automatic.
- **Recipient keys** — MailGPG checks each address and fingerprint again before encryption. Disabled, revoked, expired and non-encryption keys cannot be used.
- **Gateway mail** — read Base64-wrapped OpenPGP text from gpg4o and PGP/MIME payloads re-encoded by Exchange. For partitioned mail the viewer displays the decrypted text, without a separate encrypted HTML copy.
- **Diagnostics** — the most recent decryption failure and retry advice stay in memory until cleared or the extension restarts. No message headers or key identifiers are stored in this diagnostic.
- **Decryption limits** — MailGPG allows up to 256 MiB of decrypted MIME data per message, including encoded attachments. Each GPG decryption has 55 seconds, including passphrase entry. If either limit is exceeded, MailGPG discards the entire result. Check Diagnostics for the reason. After a timeout, reopen the message to retry.
- **Encrypt** outgoing emails to recipients with known public keys
- **Blind copies** — MailGPG hides the OpenPGP key IDs of Bcc-only recipients. Keys shared with To, Cc or the sender remain visible. For messages with hidden keys, MailGPG skips extra recipients configured through GPG’s `encrypt-to` and `hidden-encrypt-to` options. The sender’s selected key is included explicitly.
- **Signature metadata** — detached signatures use the hash reported by GPG in the MIME `micalg` parameter.
- **Decrypt** incoming encrypted emails inline in Mail
- **Inline PGP** — when a plain-text message contains prose around an encrypted block, MailGPG frames the decrypted text and labels the surrounding text separately. Only the block was encrypted. Any signature inside it covers only that block. Check Mail’s signature status separately. HTML in either section is shown as literal text.
- **Verify** incoming signatures locally, including during indexing. If a signing key is missing, choose **Signature Details → Fetch Key and Verify** to send the key ID to your configured keyservers, import the public key and recheck the original message. The details show the new result immediately. Reopen the message to refresh Mail’s header. Check the fingerprint independently before trusting the key.
- **Outgoing key lookup** — automatically fetches missing recipient keys from keyservers when encryption is enabled
- **Recipient key pinning** — saves each address’s fingerprint after successful encryption. To change it, open the new key in Manage Keys, verify the fingerprint with the recipient through another channel, and choose **Replace pin** for that address. Changing GPG trust alone leaves pins unchanged.
- **Key management** — import, delete, set trust levels, manage public and private keys
- Per-compose controls via a panel in the Mail compose window

## Architecture

MailGPG uses a two-process design required by Apple's MailKit sandboxing:

- **Host app** (`MailGPG.app`) — registers its bundled LaunchAgent with `SMAppService`; the agent runs unsandboxed, executes GPG subprocesses, and exposes results over XPC
- **Mail extension** (`MailGPGExtension`) — sandboxed MailKit extension loaded by Mail; handles all UI and delegates GPG operations to the host app via XPC

The Homebrew cask installs the app but does not write files into `~/Library/LaunchAgents`.
On first launch, MailGPG registers its bundled helper with macOS and cleans up
any legacy LaunchAgent plist left by an older cask version. Homebrew upgrades
stop the old helper; open the app again so the new helper starts from the new
app bundle.

## License

GPL-3.0
