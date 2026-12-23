// HelperRegistration.swift
// MailGPG (host app only)

import Foundation
import ServiceManagement
import os

private let registrationLog = Logger(subsystem: "com.mahaupt.mailgpg", category: "registration")

enum HelperRegistration {

    static let label = "com.mahaupt.mailgpg"
    static let plistName = "\(label).plist"

    private static var service: SMAppService {
        SMAppService.agent(plistName: plistName)
    }

    static var legacyPlistURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/LaunchAgents/\(plistName)")
    }

    static func isLaunchedAsAgent(environment: [String: String]) -> Bool {
        environment["XPC_SERVICE_NAME"] == label
    }

    static func isHostingTests(environment: [String: String]) -> Bool {
        environment["XCTestConfigurationFilePath"] != nil
    }

    enum Step: Equatable {
        case removeLegacyPlist
        case bootOut
        case unregister
        case register
    }

    static func steps(
        legacyPlistExists: Bool,
        status: SMAppService.Status,
        jobLoaded: Bool
    ) -> [Step] {
        let migration: [Step] = legacyPlistExists ? [.removeLegacyPlist, .bootOut] : []
        let loaded = jobLoaded && !legacyPlistExists

        switch status {
        case .enabled:
            return migration + (loaded ? [] : [.unregister, .register])
        case .requiresApproval:
            return migration
        case .notRegistered, .notFound:
            return migration + [.register]
        @unknown default:
            return migration + [.register]
        }
    }

    enum Outcome: Equatable {
        case running
        case notRunning
        case requiresApproval
        case failed
    }

    static func outcome(status: SMAppService.Status, jobRunning: Bool) -> Outcome {
        switch status {
        case .enabled: return jobRunning ? .running : .notRunning
        case .requiresApproval: return .requiresApproval
        default: return .failed
        }
    }

    static func jobRunning(launchctlPrint output: String) -> Bool {
        output.split(separator: "\n").contains { line in
            line.trimmingCharacters(in: .whitespaces).hasPrefix("pid = ")
        }
    }

    private static var serviceTarget: String {
        "gui/\(getuid())/\(label)"
    }

    static func ensureRegistered() async -> (outcome: Outcome, error: String?) {
        let fileManager = FileManager.default
        let before = service.status
        let legacyPlistExists = fileManager.fileExists(atPath: legacyPlistURL.path)
        let jobLoaded = launchctl("print", serviceTarget) != nil
        let plan = steps(
            legacyPlistExists: legacyPlistExists,
            status: before,
            jobLoaded: jobLoaded
        )
        registrationLog.info(
            "helper registration: status=\(String(describing: before), privacy: .public) steps=\(String(describing: plan), privacy: .public)"
        )

        var registrationError: String?
        var legacyMigrationFailed = false

        for step in plan {
            if legacyMigrationFailed && step == .register { continue }

            switch step {
            case .removeLegacyPlist:
                do {
                    try fileManager.removeItem(at: legacyPlistURL)
                } catch {
                    legacyMigrationFailed = true
                    registrationError = error.localizedDescription
                    registrationLog.error(
                        "could not remove legacy launch agent: \(error.localizedDescription, privacy: .public)"
                    )
                }
            case .bootOut:
                guard jobLoaded else { continue }
                launchctl("bootout", serviceTarget)
                if launchctl("print", serviceTarget) != nil {
                    legacyMigrationFailed = true
                    registrationError = "Could not stop the legacy MailGPG helper."
                    registrationLog.error("legacy helper is still loaded after bootout")
                }
            case .unregister:
                do {
                    try await service.unregister()
                } catch {
                    registrationError = error.localizedDescription
                    registrationLog.error(
                        "could not unregister stale helper: \(error.localizedDescription, privacy: .public)"
                    )
                }
            case .register:
                do {
                    try service.register()
                    registrationError = nil
                } catch {
                    registrationError = error.localizedDescription
                    registrationLog.error(
                        "helper registration failed: \(error.localizedDescription, privacy: .public)"
                    )
                }
            }
        }

        let status = service.status
        let result = outcome(status: status, jobRunning: status == .enabled ? await waitForJob() : false)
        if legacyMigrationFailed { return (.failed, registrationError) }
        return (result, result == .running || result == .requiresApproval ? nil : registrationError)
    }

    private static func waitForJob() async -> Bool {
        for attempt in 0..<6 {
            if attempt > 0 { try? await Task.sleep(for: .milliseconds(500)) }
            if let output = launchctl("print", serviceTarget), jobRunning(launchctlPrint: output) {
                return true
            }
        }
        return false
    }

    @discardableResult
    private static func launchctl(_ arguments: String...) -> String? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        process.arguments = arguments
        let output = Pipe()
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice

        do {
            try process.run()
        } catch {
            registrationLog.error(
                "launchctl \(arguments.joined(separator: " "), privacy: .public): \(error.localizedDescription, privacy: .public)"
            )
            return nil
        }

        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { return nil }
        return String(data: data, encoding: .utf8)
    }
}
