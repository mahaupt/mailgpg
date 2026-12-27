#!/bin/bash
# Called from the clean checkout under test on a disposable GitHub-hosted Mac.
set -euo pipefail
[[ "$RUNNER_ENVIRONMENT" == github-hosted && "$RUNNER_OS" == macOS ]]
listener=MailGPG/GPGServiceListener.swift
git diff --exit-code HEAD
app="$RUNNER_TEMP/derived/Build/Products/Debug/MailGPG.app"
extension="$app/Contents/PlugIns/MailGPGExtension.appex"

build() {
  xcodebuild build -quiet -project MailGPG.xcodeproj -scheme MailGPG -configuration Debug \
    -derivedDataPath "$RUNNER_TEMP/derived" -destination 'platform=macOS,arch=arm64' \
    CODE_SIGN_STYLE=Manual CODE_SIGN_IDENTITY=- DEVELOPMENT_TEAM= \
    PROVISIONING_PROFILE_SPECIFIER= PROVISIONING_PROFILE= \
    CODE_SIGNING_ALLOWED=YES CODE_SIGNING_REQUIRED=YES ENABLE_DEBUG_DYLIB=NO \
    SWIFT_ACTIVE_COMPILATION_CONDITIONS='$(inherited) MAILGPG_ADHOC_E2E'
}

# Build once to obtain the signed extension's identity. Never accept a hash
# supplied by a caller, a defaults setting or the runtime environment.
build
codesign --verify --strict "$extension"
hash=$(codesign -dv --verbose=4 "$extension" 2>&1 | sed -n 's/^CDHash=//p')
[[ "$hash" =~ ^[0-9a-f]{40}$ ]]
requirement="identifier \"com.mahaupt.MailGPG.MailGPGExtension\" and cdhash H\"$hash\""
echo "Checking test peer requirement: $requirement"
codesign --verify --strict -R="$requirement" "$extension"
wrong="identifier \"com.mahaupt.MailGPG.MailGPGExtension\" and cdhash H\"0000000000000000000000000000000000000000\""
if codesign --verify --strict -R="$wrong" "$extension"; then
  echo '::error::Mismatched extension hash accepted'
  exit 1
fi

# Only this temporary copy of the helper gets a test-only trust policy.
# Leave production source, build settings and XPC message handling intact.
backup=$(mktemp)
cp "$listener" "$backup"
trap 'cp "$backup" "$listener"' EXIT
python3 - "$listener" "$requirement" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
source = path.read_text()
start = source.index('        guard let team = Self.signingTeam(), let requirement = Self.clientRequirement(team: team) else {')
end = source.index('        connection.setCodeSigningRequirement(requirement)', start)
path.write_text(source[:start] + f'''        #if DEBUG && MAILGPG_ADHOC_E2E
        let requirement = #"{sys.argv[2]}"#
        #else
''' + source[start:end] + '        #endif\n' + source[end:])
PY
build
cp "$backup" "$listener"
trap - EXIT
git diff --exit-code HEAD

for bundle in "$app" "$extension"; do
  codesign --verify --strict --verbose "$bundle"
  codesign -dv "$bundle" 2>&1 | grep '^Signature=adhoc'
done
# Fail if rebuilding the helper also changed the extension.
codesign --verify --strict -R="$requirement" "$extension"
