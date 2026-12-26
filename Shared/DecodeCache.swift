import Foundation

// The host target defaults to MainActor. Cache callbacks run on XPC queues.
// Swift 6.2 introduced both default isolation and SendableMetatype.
#if compiler(>=6.2)
nonisolated private protocol CacheIsolation: SendableMetatype {}
#else
private protocol CacheIsolation {}
#endif

/// MailKit waits synchronously, but XPC replies can arrive after Mail's deadline.
final class DecodeCache<Value>: CacheIsolation, @unchecked Sendable {
    private final class Request: @unchecked Sendable {
        var groupDone = false
        let group = DispatchGroup()
        var value: Value?
        init() { group.enter() }
    }

    private let lock = NSLock()
    private let limit: Int
    private var entries: [String: Value] = [:]
    private var order: [String] = []
    private var pending: [String: Request] = [:]

    init(limit: Int = 24) {
        precondition(limit > 0)
        self.limit = limit
    }

    func store(_ value: Value, for key: String) {
        lock.withLock { insert(value, for: key) }
    }

    private func insert(_ value: Value, for key: String) {
        order.removeAll { $0 == key }
        order.append(key)
        entries[key] = value
        if order.count > limit { entries.removeValue(forKey: order.removeFirst()) }
    }

    func removeAll() {
        lock.withLock {
            entries.removeAll()
            order.removeAll()
            pending.removeAll()
        }
    }

    func decode(key: String, timeout: TimeInterval,
                start: (@escaping @Sendable (Value?) -> Void) -> Void) throws -> Value? {
        lock.lock()
        if let hit = entries[key] {
            lock.unlock()
            return hit
        }
        let existing = pending[key]
        let request = existing ?? Request()
        pending[key] = request
        lock.unlock()

        if existing == nil {
            start { [weak self] value in
                self?.finish(request, key: key, value: value)
            }
            // Allow late results, but retire a lost reply so a retry can start.
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout * 2) { [weak self, weak request] in
                if let request { self?.finish(request, key: key, value: nil) }
            }
        }
        guard request.group.wait(timeout: .now() + timeout) == .success else {
            throw URLError(.timedOut)
        }
        return lock.withLock { request.value }
    }

    private func finish(_ request: Request, key: String, value: Value?) {
        lock.withLock {
            // Only the first callback wins. Replies from before a reset must
            // still wake their original callers without populating the cache.
            guard !request.groupDone else { return }
            request.groupDone = true
            request.value = value
            if pending[key] === request {
                pending.removeValue(forKey: key)
                if let value { insert(value, for: key) }
            }
            request.group.leave()
        }
    }
}
