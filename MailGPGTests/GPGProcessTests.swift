import XCTest
@testable import MailGPG

final class GPGProcessTests: XCTestCase {
    private func shell(_ command: String) -> Process {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", command]
        return process
    }

    func testTimeoutStopsUnresponsiveChildAndAllowsRetry() throws {
        let child = shell("trap '' TERM; exec /bin/sleep 15")
        let start = Date()
        XCTAssertThrowsError(try GPGProcess.run(child, input: Data(repeating: 1, count: 500000), timeout: 0.3)) {
            XCTAssertEqual(GPGXPCError(nsError: $0), .timedOut)
        }
        XCTAssertFalse(child.isRunning)
        XCTAssertLessThan(Date().timeIntervalSince(start), 3)
        XCTAssertEqual(try GPGProcess.run(shell("printf ok"), timeout: 2).stdout, Data("ok".utf8))
    }

    func testTimeoutAfterClosingOutput() {
        let child = shell("exec 1>&- 2>&-; exec /bin/sleep 15")
        XCTAssertThrowsError(try GPGProcess.run(child, timeout: 0.2)) {
            XCTAssertEqual(GPGXPCError(nsError: $0), .timedOut)
        }
        XCTAssertFalse(child.isRunning)
    }

    func testExactLimitAndConcurrentIO() throws {
        let data = Data(repeating: 65, count: 300000)
        let result = try GPGProcess.run(shell("exec /usr/bin/tee /dev/stderr"),
                                        input: data, timeout: 3, maxOutput: data.count)
        XCTAssertEqual(result.stdout, data)
        XCTAssertEqual(result.stderr.count, 65536)
        XCTAssertEqual(result.exitCode, 0)
    }

    func testOneByteOverLimitStopsBeforeExit() {
        let child = shell("printf hello; exec /bin/sleep 15")
        XCTAssertThrowsError(try GPGProcess.run(child, timeout: 2, maxOutput: 4)) {
            XCTAssertEqual(GPGXPCError(nsError: $0), .outputTooLarge)
        }
        XCTAssertFalse(child.isRunning)
    }

    func testEarlyExitWithPendingInput() throws {
        let result = try GPGProcess.run(shell("exit 7"), input: Data(repeating: 1, count: 500000), timeout: 2)
        XCTAssertEqual(result.exitCode, 7)
    }

    func testInteractiveTimeouts() {
        let verify = GPGProcess.timeout(for: ["--verify"])
        let decrypt = GPGProcess.timeout(for: ["--decrypt"])
        XCTAssertLessThan(verify, 5)
        XCTAssertGreaterThan(decrypt, verify)
        XCTAssertLessThan(decrypt, 60)
        XCTAssertGreaterThan(GPGProcess.timeout(for: ["--sign", "--encrypt"]), decrypt)
    }
}
