// AppDelegate.swift
// MailGPG (host app only)

import AppKit
import os

private let appLog = Logger(subsystem: "com.mahaupt.mailgpg", category: "app")

@MainActor
class AppDelegate: NSObject, NSApplicationDelegate {

    /// Kept alive for the entire lifetime of the app.
    /// If this is deallocated, the XPC listener stops accepting connections.
    private var serviceListener: GPGServiceListener?

    private let environment = ProcessInfo.processInfo.environment

    func applicationDidFinishLaunching(_ notification: Notification) {
        guard !HelperRegistration.isHostingTests(environment: environment) else { return }

        guard HelperRegistration.isLaunchedAsAgent(environment: environment) else {
            Task {
                let result = await HelperRegistration.ensureRegistered()
                switch result.outcome {
                case .running:
                    appLog.info("helper is running")
                case .requiresApproval:
                    appLog.info("helper requires approval in System Settings → General → Login Items")
                case .notRunning, .failed:
                    appLog.error(
                        "helper registration failed: \(result.error ?? "helper is not running", privacy: .public)"
                    )
                }
                NSApp.terminate(nil)
            }
            return
        }

        let listener = GPGServiceListener()
        listener.start()
        serviceListener = listener

        // Start gpg-agent in the background so it is ready before the first
        // sign / decrypt operation.  Failures are non-fatal — the agent will
        // start on demand when GPG needs it; this just avoids the initial delay.
        DispatchQueue.global(qos: .background).async {
            _ = try? GPGAgent.ensureRunning()
        }
    }
}
