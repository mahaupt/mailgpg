// HelperRegistrationTests.swift
// MailGPGTests

import ServiceManagement
import Security
import XCTest
@testable import MailGPG

final class HelperRegistrationTests: XCTestCase {

    func testLaunchRoleDetection() {
        XCTAssertTrue(HelperRegistration.isLaunchedAsAgent(
            environment: ["XPC_SERVICE_NAME": "com.mahaupt.mailgpg"]
        ))
        XCTAssertFalse(HelperRegistration.isLaunchedAsAgent(
            environment: ["XPC_SERVICE_NAME": "application.com.mahaupt.MailGPG.1234"]
        ))
        XCTAssertFalse(HelperRegistration.isLaunchedAsAgent(environment: [:]))
    }

    func testTestHostDetection() {
        XCTAssertTrue(HelperRegistration.isHostingTests(
            environment: ["XCTestConfigurationFilePath": "/tmp/test.xctestconfiguration"]
        ))
        XCTAssertFalse(HelperRegistration.isHostingTests(environment: [:]))
    }

    func testFreshInstallRegisters() {
        XCTAssertEqual(
            HelperRegistration.steps(legacyPlistExists: false, status: .notRegistered, jobLoaded: false),
            [.register]
        )
    }

    func testRegisteredAndRunningDoesNothing() {
        XCTAssertEqual(
            HelperRegistration.steps(legacyPlistExists: false, status: .enabled, jobLoaded: true),
            []
        )
    }

    func testRegisteredButStoppedIsReregistered() {
        XCTAssertEqual(
            HelperRegistration.steps(legacyPlistExists: false, status: .enabled, jobLoaded: false),
            [.unregister, .register]
        )
    }

    func testLegacyPlistIsRemovedAndBootedOutBeforeRegistering() {
        XCTAssertEqual(
            HelperRegistration.steps(legacyPlistExists: true, status: .notRegistered, jobLoaded: true),
            [.removeLegacyPlist, .bootOut, .register]
        )
    }

    func testLegacyPlistAndExistingRegistrationEndWithOneJob() {
        XCTAssertEqual(
            HelperRegistration.steps(legacyPlistExists: true, status: .enabled, jobLoaded: true),
            [.removeLegacyPlist, .bootOut, .unregister, .register]
        )
    }

    func testRequiresApprovalIsLeftToTheUser() {
        XCTAssertEqual(
            HelperRegistration.steps(legacyPlistExists: false, status: .requiresApproval, jobLoaded: false),
            []
        )
        XCTAssertEqual(
            HelperRegistration.steps(legacyPlistExists: true, status: .requiresApproval, jobLoaded: true),
            [.removeLegacyPlist, .bootOut]
        )
    }

    func testOutcomesReflectRegistrationAndLaunchState() {
        XCTAssertEqual(HelperRegistration.outcome(status: .enabled, jobRunning: true), .running)
        XCTAssertEqual(HelperRegistration.outcome(status: .enabled, jobRunning: false), .notRunning)
        XCTAssertEqual(HelperRegistration.outcome(status: .requiresApproval, jobRunning: false), .requiresApproval)
        XCTAssertEqual(HelperRegistration.outcome(status: .notRegistered, jobRunning: true), .failed)
        XCTAssertEqual(HelperRegistration.outcome(status: .notFound, jobRunning: false), .failed)
    }

    func testJobRunningRequiresAProcessID() {
        let running = """
            gui/501/com.mahaupt.mailgpg = {
                state = running
                pid = 4242
            }
            """
        let waiting = """
            gui/501/com.mahaupt.mailgpg = {
                state = not running
                parent pid = 1
            }
            """
        XCTAssertTrue(HelperRegistration.jobRunning(launchctlPrint: running))
        XCTAssertFalse(HelperRegistration.jobRunning(launchctlPrint: waiting))
        XCTAssertFalse(HelperRegistration.jobRunning(launchctlPrint: ""))
    }

    func testBundledLaunchAgentMatchesHostApp() throws {
        let url = Bundle.main.bundleURL
            .appendingPathComponent("Contents/Library/LaunchAgents/\(HelperRegistration.plistName)")
        let data = try Data(contentsOf: url)
        let plist = try XCTUnwrap(
            PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        )

        XCTAssertEqual(plist["Label"] as? String, HelperRegistration.label)
        XCTAssertEqual(plist["AssociatedBundleIdentifiers"] as? String, Bundle.main.bundleIdentifier)
        XCTAssertEqual(plist["BundleProgram"] as? String, "Contents/MacOS/MailGPG")
        XCTAssertNil(plist["ProgramArguments"])
        XCTAssertEqual(plist["KeepAlive"] as? Bool, true)
        XCTAssertEqual(plist["MachServices"] as? [String: Bool], [GPGServiceName: true])
    }

    func testXPCRequirementUsesHostTeam() throws {
        XCTAssertNil(GPGServiceListener.clientRequirement(team: ""))
        XCTAssertNil(GPGServiceListener.clientRequirement(team: "BAD\"TEAM00"))
        let text = try XCTUnwrap(GPGServiceListener.clientRequirement(team: "ABC1234567"))
        XCTAssertTrue(text.contains("ABC1234567"))
        XCTAssertTrue(text.contains("com.mahaupt.MailGPG.MailGPGExtension"))
        XCTAssertTrue(text.contains("anchor apple generic"))
        var requirement: SecRequirement?
        XCTAssertEqual(SecRequirementCreateWithString(text as CFString, [], &requirement), errSecSuccess)
    }
}
