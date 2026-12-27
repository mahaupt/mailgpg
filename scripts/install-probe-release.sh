#!/bin/bash
set -euo pipefail
[[ "$RUNNER_ENVIRONMENT" == github-hosted && "$RUNNER_OS" == macOS ]]
cd "$(mktemp -d)"
curl -fsSL --retry 2 https://github.com/mahaupt/mailgpg/releases/download/v0.3.8/MailGPG-0.3.8.dmg -o MailGPG.dmg
echo '7435955ad7058d36b8ab978e9392e01f9a8896542fe094b8f5bce1df10f3a8e3  MailGPG.dmg' | shasum -a 256 -c -
hdiutil attach -nobrowse -readonly -mountpoint "$PWD/image" MailGPG.dmg
trap 'hdiutil detach "$PWD/image"' EXIT
ditto image/MailGPG.app /Applications/MailGPG.app
codesign --verify --deep --strict --verbose /Applications/MailGPG.app
open /Applications/MailGPG.app
sleep 3
pluginkit -m -v -i com.mahaupt.MailGPG.MailGPGExtension || true
