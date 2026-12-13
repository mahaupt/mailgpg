# This file is the initial template for the mahaupt/homebrew-mailgpg tap.
# Copy it to: mahaupt/homebrew-mailgpg/Casks/mailgpg-nodeps.rb
# Version and sha256 are updated automatically by the release GitHub Action.

cask "mailgpg-nodeps" do
  version "1.0.0"
  sha256 "placeholder_updated_by_ci"

  url "https://github.com/mahaupt/mailgpg/releases/download/v#{version}/MailGPG-#{version}.dmg"
  name "MailGPG"
  desc "Native macOS Mail extension for GPG email encryption and signing without Homebrew GPG dependencies"
  homepage "https://github.com/mahaupt/mailgpg"

  # Minimum macOS version
  depends_on macos: :sonoma

  app "MailGPG.app"

  postflight_steps do
    mkdir_p "Library/LaunchAgents", base: :home
    write_file "Library/LaunchAgents/com.mahaupt.mailgpg.plist", <<~XML, base: :home
      <?xml version="1.0" encoding="UTF-8"?>
      <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
      <plist version="1.0">
      <dict>
        <key>Label</key>
        <string>com.mahaupt.mailgpg</string>
        <key>AssociatedBundleIdentifiers</key>
        <string>com.mahaupt.MailGPG</string>
        <key>ProgramArguments</key>
        <array>
          <string>{{appdir}}/MailGPG.app/Contents/MacOS/MailGPG</string>
        </array>
        <key>KeepAlive</key>
        <true/>
        <key>MachServices</key>
        <dict>
          <key>com.mahaupt.mailgpg.gpgservice</key>
          <true/>
        </dict>
      </dict>
      </plist>
    XML

    # Homebrew's sandbox replaces HOME. Resolve the real home and UID for launchctl.
    run "/bin/sh",
      args: [
        "-c",
        <<~SH,
          home=$(/usr/bin/id -P | /usr/bin/cut -d: -f9)
          uid=$(/usr/bin/id -u)
          if [ -z "$home" ] || [ -z "$uid" ]; then
            exit 1
          fi
          /bin/launchctl bootout \
            "gui/$uid" \
            "$home/Library/LaunchAgents/com.mahaupt.mailgpg.plist" \
            >/dev/null 2>&1 || true
          /bin/launchctl bootstrap \
            "gui/$uid" \
            "$home/Library/LaunchAgents/com.mahaupt.mailgpg.plist"
        SH
      ],
      print_stderr: false
  end

  uninstall_postflight_steps do
    if_path_exists "Library/LaunchAgents/com.mahaupt.mailgpg.plist", base: :home do
      # Homebrew's sandbox replaces HOME. Resolve the real home and UID for launchctl.
      run "/bin/sh",
        args: [
          "-c",
          <<~SH,
            home=$(/usr/bin/id -P | /usr/bin/cut -d: -f9)
            uid=$(/usr/bin/id -u)
            if [ -z "$home" ] || [ -z "$uid" ]; then
              exit 1
            fi
            /bin/launchctl bootout \
              "gui/$uid" \
              "$home/Library/LaunchAgents/com.mahaupt.mailgpg.plist"
          SH
        ],
        must_succeed: false,
        print_stderr: false
      remove "Library/LaunchAgents/com.mahaupt.mailgpg.plist", base: :home
    end
  end

  caveats <<~EOS
    This cask does not install `gnupg` or `pinentry-mac`.
    Make sure a supported `gpg` binary and GUI pinentry are already installed.

    To finish setup, enable the Mail extension:
      Mail → Settings → Extensions → MailGPG ✓

    Restart Mail if it was already open.
  EOS
end
