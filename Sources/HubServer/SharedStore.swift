import ChannelServer
import Foundation

// The shared store, protocol.md section 16: collections of small records devices read, write and watch

struct StoreLimits {
  var collections = 64
  var records = 2000
  var value = 4 << 20
  var info = 16 << 10
  var collection = 256 << 20
  /// Larger values are left out of `hub/store/watch` and stored in files of their own
  var inline = 64 << 10
}

/// Who is calling, asked again whenever access may have changed
typealias CurrentCaller = () -> Caller

/// Confined to the hub's queue. Files go through the storage queue.
final class SharedStore {
  private struct Record {
    var id: String
    var revision: Int
    var size: Int
    var sha256: String
    /// Everything but the value, in the protocol's order
    var header: JSONObject
    /// Nil when it is in a file of its own
    var value: JSON?
    var json: JSON {
      var object = header
      if let value { object["value"] = value }
      return .object(object)
    }
  }
  private final class Collection {
    let name: String
    var title: String?
    var openToDevices = true
    var revision = 0
    /// Ids in the order they were first put
    var order: [String] = []
    var records: [String: Record] = [:]
    var size = 0
    let store: JSONStore

    init(_ name: String, storage: Storage) {
      self.name = name
      store = JSONStore("store/\(name).json", storage: storage)
      store.encode = { [unowned self] in
        var object: JSONObject = ["schema": 1]
        if let title { object["title"] = .string(title) }
        object["read"] = .string(read)
        object["revision"] = .int(revision)
        object["records"] = .array(all)
        return .object(object)
      }
    }
    var read: String { openToDevices ? "devices" : "granted" }
    var all: [JSON] { order.compactMap { records[$0]?.json } }
    var info: JSON {
      var object: JSONObject = ["name": .string(name)]
      if let title { object["title"] = .string(title) }
      object["read"] = .string(read)
      object["revision"] = .int(revision)
      object["count"] = .int(records.count)
      object["size"] = .int(size)
      return .object(object)
    }
    func decode(_ json: JSON) throws {
      guard json["schema"]?.int == 1, let list = json["records"]?.array, let revision = json["revision"]?.int else {
        throw ChannelFailure("unsupported collection file")
      }
      title = json["title"]?.string
      // Anything but the open setting is the closed one
      openToDevices = json["read"]?.string == "devices"
      self.revision = revision
      for item in list {
        guard var header = item.object, let id = header["id"]?.string, isRecordId(id), let revision = header["revision"]?.int,
          let size = header["size"]?.int, let sha256 = header["sha256"]?.string, isHash(sha256)
        else { throw ChannelFailure("unsupported record") }
        let value = header["value"]
        header["value"] = nil
        set(Record(id: id, revision: revision, size: size, sha256: sha256, header: header, value: value))
      }
    }
    func set(_ record: Record) {
      if let old = records.updateValue(record, forKey: record.id) { size -= old.size } else { order.append(record.id) }
      size += record.size
    }
    func remove(_ id: String) {
      guard let old = records.removeValue(forKey: id) else { return }
      size -= old.size
      order.removeAll { $0 == id }
    }
  }
  /// One stream of `hub/store/watch`: sends what changed since its last value
  private final class Watcher {
    let stream: IncomingStream
    let caller: CurrentCaller
    var all = false
    var put: [String] = []
    var deleted: [String] = []
    var scheduled = false
    init(stream: IncomingStream, caller: @escaping CurrentCaller) {
      self.stream = stream
      self.caller = caller
    }
  }

  var limits = StoreLimits()
  private let security: Security
  private let storage: Storage
  private var collections: [String: Collection] = [:]
  private var watchers: [String: [ObjectIdentifier: Watcher]] = [:]
  /// Values being written, not yet named by a record: how many puts write each
  private var writing: [String: Int] = [:]
  /// The collections, or who may see them, changed
  var onChange: () -> Void = {}

  init(storage: Storage, security: Security) {
    self.storage = storage
    self.security = security
  }

  private var folder: URL { storage.url("store") }
  private func file(_ sha256: String) -> URL { folder.appendingPathComponent("values/\(sha256)") }

  func load() {
    guard let files = try? FileManager.default.contentsOfDirectory(atPath: folder.path) else { return }
    var corrupt = files.contains { $0.contains(".json.corrupt-") }
    for file in files where file.hasSuffix(".json") {
      let name = String(file.dropLast(5))
      guard isCollectionName(name) else { continue }
      let collection = Collection(name, storage: storage)
      collection.store.load(collection.decode)
      if collection.store.corrupt { corrupt = true } else { collections[name] = collection }
    }
    // Values left by a stop between two writes. A collection that was moved aside still names its own.
    let values = folder.appendingPathComponent("values")
    guard !corrupt, let stored = try? FileManager.default.contentsOfDirectory(atPath: values.path) else { return }
    let used = Set(collections.values.flatMap { $0.records.values.map(\.sha256) })
    for name in stored where !used.contains(name) { storage.remove(values.appendingPathComponent(name)) }
  }

  // MARK: Access

  private func canWrite(_ caller: Caller, _ name: String) -> Bool {
    caller.owner || (!security.lockdown && security.grants.allowsPath(caller, "hub/store/\(name)/write"))
  }
  private func canRead(_ caller: Caller, _ name: String) -> Bool {
    if canWrite(caller, name) { return true }
    if security.lockdown { return false }
    if caller.device != nil, collections[name]?.openToDevices ?? true { return true }
    return security.grants.allowsPath(caller, "hub/store/\(name)/read")
  }
  func visible(_ caller: Caller) -> JSON {
    .array(collections.values.filter { canRead(caller, $0.name) }.sorted { $0.name < $1.name }.map(\.info))
  }
  /// Grants, groups or devices changed: ends the streams of callers who lost their access
  func accessChanged() {
    onChange()
    for (name, list) in watchers {
      for (id, watcher) in list where !canRead(watcher.caller(), name) {
        forget(id, name)
        watcher.stream.fail(.forbidden)
      }
    }
  }

  // MARK: Calls

  func configure(_ call: IncomingCall) throws {
    let body = call.body
    let name = try collectionName(body?["name"])
    let title = body?["title"], read = body?["read"], permissions = body?["permissions"]
    if let title, title.string.map({ $0.utf16.count <= 128 }) != true { throw invalid("invalid title") }
    if let read, read != "devices", read != "granted" { throw invalid("invalid read") }
    var names: [(String, String)] = []
    for key in ["read", "write"] {
      guard let label = permissions?[key] else { continue }
      guard let label = label.string, !label.isEmpty, label.utf16.count <= 128 else { throw invalid("invalid permissions") }
      names.append(("hub/store/\(name)/\(key)", label))
    }
    let collection: Collection
    if let existing = collections[name] {
      collection = existing
    } else {
      guard collections.count < limits.collections else { throw invalid("too many collections") }
      collection = Collection(name, storage: storage)
      collections[name] = collection
    }
    if let title = title?.string { collection.title = title.isEmpty ? nil : title }
    if let read { collection.openToDevices = read == "devices" }
    for (path, label) in names { security.names.add(path, name: label) }
    accessChanged()
    let info = collection.info
    save(collection, call) { info }
  }
  func removeCollection(_ call: IncomingCall) throws {
    let collection = try existing(try collectionName(call.body?["name"]))
    collections[collection.name] = nil
    for key in ["read", "write"] { security.names.remove("hub/store/\(collection.name)/\(key)") }
    changed(collection.name) { $0.all = true }
    accessChanged()
    storage.remove(collection.store.url)
    dropValues(collection.records.values.map(\.sha256))
    storage.whenWritten { call.respond(nil) }
  }
  func put(_ call: IncomingCall, _ caller: Caller) throws {
    let body = call.body
    let name = try collectionName(body?["collection"])
    guard canWrite(caller, name) else { throw ChannelFailure.forbidden }
    _ = try existing(name)
    let id = try recordId(body)
    guard let value = body?["value"] else { throw invalid("invalid value") }
    let data = value.data
    if data.count > limits.value { throw invalid("value too large") }
    let info = body?["info"]
    if let info, info.data.count > limits.info { throw invalid("invalid info") }
    _ = try checkRevision(name, id, body?["if"])
    let sha256 = HubCrypto.hex(HubCrypto.sha256(data))
    var header: JSONObject = ["id": .string(id), "revision": 0, "at": .string(isoNow())]
    var by = JSONObject()
    if let key = caller.key { by["key"] = .string(key) }
    if let device = caller.device { by["device"] = .string(device.id) }
    header["by"] = .object(by)
    header["size"] = .int(data.count)
    header["sha256"] = .string(sha256)
    if let info { header["info"] = info }

    let place = { [unowned self] (stored: JSON?) throws in
      let collection = try existing(name)
      let old = try checkRevision(name, id, body?["if"])
      if old == nil, collection.records.count >= limits.records { throw invalid("collection is full") }
      if collection.size - (old?.size ?? 0) + data.count > limits.collection { throw invalid("collection is full") }
      collection.revision += 1
      header["revision"] = .int(collection.revision)
      collection.set(Record(id: id, revision: collection.revision, size: data.count, sha256: sha256, header: header, value: stored))
      changed(name) { watcher in
        watcher.deleted.removeAll { $0 == id }
        if !watcher.put.contains(id) { watcher.put.append(id) }
      }
      onChange()
      let answer = JSON.object(header)
      save(collection, call) { [unowned self] in
        if let old, old.sha256 != sha256 { dropValues([old.sha256]) }
        return answer
      }
    }
    guard data.count > limits.inline else { return try place(value) }
    // The value first, so no record ever names a file that isn't there. Everything may have changed when it is.
    writing[sha256, default: 0] += 1
    storage.write(data, to: file(sha256), mode: 0o644) { [weak self] error in
      guard let self else { return }
      writing[sha256] = writing[sha256].flatMap { $0 > 1 ? $0 - 1 : nil }
      do {
        if let error { throw error }
        try place(nil)
      } catch {
        dropValues([sha256])
        call.fail(ChannelFailure(error))
      }
    }
  }
  func delete(_ call: IncomingCall, _ caller: Caller) throws {
    let name = try collectionName(call.body?["collection"])
    guard canWrite(caller, name) else { throw ChannelFailure.forbidden }
    let collection = try existing(name)
    let id = try recordId(call.body)
    guard let old = try checkRevision(name, id, call.body?["if"]) else { throw notFound("record not found") }
    collection.remove(id)
    collection.revision += 1
    changed(name) { watcher in
      watcher.put.removeAll { $0 == id }
      if !watcher.deleted.contains(id) { watcher.deleted.append(id) }
    }
    onChange()
    save(collection, call) { [unowned self] in
      dropValues([old.sha256])
      return nil
    }
  }
  func get(_ call: IncomingCall, _ caller: Caller) throws {
    let name = try collectionName(call.body?["collection"])
    guard canRead(caller, name) else { throw ChannelFailure.forbidden }
    guard let record = try existing(name).records[try recordId(call.body)] else { throw notFound("record not found") }
    if record.value != nil { return call.respond(record.json) }
    storage.read(file(record.sha256)) { data in
      // Missing when it was replaced or deleted meanwhile
      guard let data, let value = try? JSON.parse(data) else { return call.fail(ChannelFailure("record changed", code: "conflict")) }
      var object = record.header
      object["value"] = value
      call.respond(.object(object))
    }
  }
  func watch(_ stream: IncomingStream, _ caller: @escaping CurrentCaller) throws {
    let name = try collectionName(stream.body?["collection"])
    guard canRead(caller(), name) else { throw ChannelFailure.forbidden }
    let watcher = Watcher(stream: stream, caller: caller)
    let id = ObjectIdentifier(watcher)
    watchers[name, default: [:]][id] = watcher
    stream.onCancel { [weak self] in self?.forget(id, name) }
    watcher.all = true
    send(watcher, name)
  }

  // MARK: Parts

  private func forget(_ id: ObjectIdentifier, _ name: String) {
    watchers[name]?[id] = nil
    if watchers[name]?.isEmpty == true { watchers[name] = nil }
  }
  /// Notes the change for every watcher; what comes within a moment goes out together
  private func changed(_ name: String, _ note: (Watcher) -> Void) {
    for watcher in watchers[name].map({ Array($0.values) }) ?? [] {
      note(watcher)
      guard !watcher.scheduled else { continue }
      watcher.scheduled = true
      storage.queue.asyncAfter(deadline: .now() + 0.01) { [weak self, weak watcher] in
        guard let self, let watcher else { return }
        watcher.scheduled = false
        send(watcher, name)
      }
    }
  }
  private func send(_ watcher: Watcher, _ name: String) {
    var object = JSONObject()
    let collection = collections[name]
    object["revision"] = .int(collection?.revision ?? 0)
    if watcher.all || collection == nil {
      object["records"] = .array(collection?.all ?? [])
      object["all"] = true
    } else if let collection {
      object["records"] = .array(watcher.put.compactMap { collection.records[$0]?.json })
      if !watcher.deleted.isEmpty { object["deleted"] = JSON(watcher.deleted) }
    }
    watcher.all = false
    watcher.put = []
    watcher.deleted = []
    watcher.stream.send(.object(object))
  }
  /// Writes the collection and answers once it is on disk
  private func save(_ collection: Collection, _ call: IncomingCall, _ answer: @escaping () -> JSON?) {
    collection.store.writeNow { error in
      if let error { call.fail(ChannelFailure(error)) } else { call.respond(answer()) }
    }
  }
  /// Deletes the files of values no record names anymore
  private func dropValues(_ hashes: [String]) {
    var dropped = Set(hashes.filter { writing[$0] == nil })
    guard !dropped.isEmpty else { return }
    for collection in collections.values { for record in collection.records.values { dropped.remove(record.sha256) } }
    for hash in dropped { storage.remove(file(hash)) }
  }
  private func collectionName(_ value: JSON?) throws -> String {
    guard let name = value?.string, isCollectionName(name) else { throw invalid("invalid collection") }
    return name
  }
  private func recordId(_ body: JSON?) throws -> String {
    guard let id = body?["id"]?.string, isRecordId(id) else { throw invalid("invalid id") }
    return id
  }
  private func existing(_ name: String) throws -> Collection {
    guard let collection = collections[name] else { throw notFound("collection not found") }
    return collection
  }
  /// The record as it is, when `if` allows changing it
  private func checkRevision(_ name: String, _ id: String, _ expected: JSON?) throws -> Record? {
    let record = try existing(name).records[id]
    guard let expected, !expected.isNull else { return record }
    guard let revision = expected.int else { throw invalid("invalid revision") }
    guard (record?.revision ?? 0) == revision else { throw ChannelFailure("record changed", code: "conflict") }
    return record
  }
}

private func invalid(_ message: String) -> ChannelFailure { ChannelFailure(message, code: "invalid_input") }
private func notFound(_ message: String) -> ChannelFailure { ChannelFailure(message, code: "not_found") }

private func isHash(_ text: String) -> Bool {
  text.utf8.count == 64 && text.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
}
private func isLowerOrDigit(_ byte: UInt8) -> Bool { (0x61...0x7A).contains(byte) || (0x30...0x39).contains(byte) }
private func isCollectionName(_ text: String) -> Bool {
  guard let first = text.utf8.first, text.utf8.count <= 64 else { return false }
  return isLowerOrDigit(first) && text.utf8.allSatisfy { isLowerOrDigit($0) || $0 == 0x2D }
}
private func isRecordId(_ text: String) -> Bool {
  func isWord(_ byte: UInt8) -> Bool { isLowerOrDigit(byte) || (0x41...0x5A).contains(byte) }
  guard let first = text.utf8.first, text.utf8.count <= 128 else { return false }
  return isWord(first) && text.utf8.allSatisfy { isWord($0) || "._:/-".utf8.contains($0) }
}
