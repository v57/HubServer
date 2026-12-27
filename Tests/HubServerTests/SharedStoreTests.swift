import XCTest
@testable import ChannelServer
@testable import HubServer

/// Hands what a peer writes to a closure
private final class AnsweringConnection: MessageConnection {
  var onMessage: ((String) -> Void)?
  var onClose: (() -> Void)?
  let answer: (JSON) -> Void
  init(_ answer: @escaping (JSON) -> Void) { self.answer = answer }
  func send(_ text: String) { answer(try! JSON.parse(text)) }
  func close() {}
}

/// What hub-server's `test/conformance/shared-store.ts` can't reach over the wire
final class SharedStoreTests: XCTestCase {
  private let queue = DispatchQueue(label: "test")
  private let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  private var kept: [AnyObject] = []
  private let owner = Caller(key: "owner", device: nil, groups: [ownersGroup], owner: true)
  private var values: URL { directory.appendingPathComponent("store/values") }
  private var large: JSON { .string(String(repeating: "x", count: StoreLimits().inline + 1)) }

  private func makeStore() -> SharedStore {
    let storage = Storage(directory: directory, queue: queue, log: { _ in })
    let security = Security(storage: storage, hubKey: "hub")
    let store = SharedStore(storage: storage, security: security)
    kept += [storage, security]
    queue.sync { store.load() }
    storage.waitForWrites()
    return store
  }
  /// The answer to a call, as the text a client gets
  private func answer(_ body: JSON, _ run: @escaping (IncomingCall) throws -> Void) -> JSON? {
    let done = expectation(description: "answer")
    var result: JSON?
    let peer = ChannelPeer(connection: AnsweringConnection { result = $0; done.fulfill() }, handler: nil)
    kept.append(peer)
    queue.async {
      let call = IncomingCall(path: "", id: 1, body: body, context: [:], peer: peer)
      do { try run(call) } catch { call.fail(ChannelFailure(error)) }
    }
    wait(for: [done], timeout: 5)
    return result?["error"] ?? result?["body"]
  }
  private func put(_ store: SharedStore, _ id: String, _ value: JSON, in name: String = "c") -> String? {
    let answer = answer(["collection": .string(name), "id": .string(id), "value": value]) { [owner] in try store.put($0, owner) }
    return answer?.string ?? answer?["id"].map { _ in "ok" }
  }

  func testLimitsHoldAndReplacingCountsOnce() {
    let store = makeStore()
    _ = answer(["name": "c"], store.configure)
    store.limits.records = 2
    store.limits.collection = 100
    func text(_ count: Int) -> JSON { .string(String(repeating: "x", count: count)) }
    XCTAssertEqual(put(store, "a", text(50)), "ok")
    XCTAssertEqual(put(store, "b", text(60)), "collection is full")
    XCTAssertEqual(put(store, "a", text(90)), "ok")
    XCTAssertEqual(put(store, "a", 1), "ok")
    XCTAssertEqual(put(store, "b", 1), "ok")
    XCTAssertEqual(put(store, "c", 1), "collection is full")
    // A refused large value leaves no file
    XCTAssertEqual(put(store, "a", large), "collection is full")
    let gone = expectation(description: "deleted")
    queue.async { self.kept.compactMap { $0 as? Storage }.last!.whenWritten { gone.fulfill() } }
    wait(for: [gone], timeout: 5)
    XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: values.path), [])
  }

  func testAStartDeletesStrayValuesButNoneOfACollectionMovedAside() throws {
    let store = makeStore()
    _ = answer(["name": "c"], store.configure)
    XCTAssertEqual(put(store, "a", large), "ok")
    let stray = values.appendingPathComponent(String(repeating: "0", count: 64))
    try Data("1".utf8).write(to: stray)
    let again = makeStore()
    XCTAssertFalse(FileManager.default.fileExists(atPath: stray.path))
    XCTAssertEqual(answer(["collection": "c", "id": "a"]) { [owner] in try again.get($0, owner) }?["value"], large)

    try Data("{ broken".utf8).write(to: directory.appendingPathComponent("store/c.json"))
    for _ in 0..<2 {
      let after = makeStore()
      XCTAssertEqual(answer(["collection": "c", "id": "a"]) { [owner] in try after.get($0, owner) }, "collection not found")
      XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: values.path).count, 1)
    }
  }

  func testHostPatterns() {
    for pattern in ["js/*", "a/b/*"] { XCTAssertTrue(isHostPattern(pattern), pattern) }
    for pattern in ["*", "/*", "js*", "js/*/x", "js/a*", "hub/*", "hub/store/*", "network/*", "a//*", "*/*", ""] { XCTAssertFalse(isHostPattern(pattern), pattern) }
    XCTAssertTrue(coversPath("js/*", "js/a/b"))
    for path in ["js", "js/", "jsx/a"] { XCTAssertFalse(coversPath("js/*", path), path) }
    XCTAssertFalse(coversPath("js/a", "js/a/b"))
  }
}
