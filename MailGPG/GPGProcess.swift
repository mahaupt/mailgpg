import Darwin
import Foundation

/// Pump all three pipes on one thread. No blocking read, write or exit wait
/// may outlive the deadline, even when a child inherits an open pipe.
enum GPGProcess {
    static func timeout(for arguments: [String]) -> TimeInterval {
        // Leave time for the XPC reply before Mail's 60s / 5s decode deadlines.
        if arguments.contains("--decrypt") { return 55 }
        if arguments.contains("--verify") { return 4 }
        if arguments.contains("--card-status") { return 5 }
        // Signing and certifying keys can require pinentry or a hardware token.
        if arguments.contains(where: ["--sign", "--detach-sign", "--lsign-key"].contains) {
            return 120
        }
        return 30
    }

    static func run(_ process: Process, input: Data = Data(), timeout: TimeInterval,
                    maxOutput: Int = .max) throws -> (stdout: Data, stderr: String, exitCode: Int32) {
        let stdin = Pipe(), stdout = Pipe(), stderr = Pipe()
        process.standardInput = stdin
        process.standardOutput = stdout
        process.standardError = stderr
        let writer = stdin.fileHandleForWriting
        let handles = [stdout.fileHandleForReading, stderr.fileHandleForReading, writer]
        defer { for handle in handles { try? handle.close() } }

        var pipes = try handles.map { handle in
            let fd = handle.fileDescriptor
            let flags = fcntl(fd, F_GETFL)
            guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else { throw ioError() }
            return pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        }
        // An early GPG exit must never send SIGPIPE to the host app.
        guard fcntl(writer.fileDescriptor, F_SETNOSIGPIPE, 1) == 0 else { throw ioError() }
        pipes[2].events = Int16(POLLOUT)

        let exited = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in exited.signal() }
        let deadline = DispatchTime.now() + timeout
        try process.run()
        defer {
            if process.isRunning {
                process.terminate()
                if exited.wait(timeout: .now() + 0.25) == .timedOut, process.isRunning {
                    kill(process.processIdentifier, SIGKILL)
                    _ = exited.wait(timeout: .now() + 0.25)
                }
            }
        }

        var output = Data(), diagnostics = Data()
        var buffer = [UInt8](repeating: 0, count: 65536)
        var sent = 0
        while pipes.contains(where: { $0.fd >= 0 }) {
            if sent == input.count, pipes[2].fd >= 0 {
                try writer.close()
                pipes[2].fd = -1
                if pipes[0].fd < 0 && pipes[1].fd < 0 { break }
            }
            guard DispatchTime.now() < deadline else { throw failure(.timedOut) }
            if poll(&pipes, 3, 50) < 0 {
                if errno == EINTR { continue }
                throw ioError()
            }

            for index in 0...1 where pipes[index].revents != 0 && pipes[index].fd >= 0 {
                let count = read(pipes[index].fd, &buffer, buffer.count)
                if count < 0 {
                    if errno == EINTR || errno == EAGAIN { continue }
                    throw ioError()
                }
                if count == 0 {
                    pipes[index].fd = -1
                } else if index == 0 {
                    guard count <= maxOutput - output.count else { throw failure(.outputTooLarge) }
                    output.append(buffer, count: count)
                } else {
                    // Drain all diagnostics, keeping only the first 64 KiB.
                    diagnostics.append(buffer, count: min(count, buffer.count - diagnostics.count))
                }
            }
            if pipes[2].fd >= 0, pipes[2].revents != 0 {
                let count = input.withUnsafeBytes { bytes in
                    write(pipes[2].fd, bytes.baseAddress!.advanced(by: sent), min(input.count - sent, buffer.count))
                }
                if count >= 0 {
                    sent += count
                } else if errno == EPIPE {
                    sent = input.count
                } else if errno != EINTR && errno != EAGAIN {
                    throw ioError()
                }
            }
        }
        guard exited.wait(timeout: deadline) == .success else { throw failure(.timedOut) }
        return (output, String(decoding: diagnostics, as: UTF8.self), process.terminationStatus)
    }

    private static func failure(_ code: GPGXPCError) -> NSError {
        GPGXPCError.make(code, message: code.decryptionAdvice)
    }

    private static func ioError() -> NSError {
        NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
    }
}
