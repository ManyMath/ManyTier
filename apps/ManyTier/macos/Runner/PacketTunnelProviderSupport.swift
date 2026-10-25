import Darwin
import Foundation
import NetworkExtension

enum PacketTunnelProviderMessageError: Error, LocalizedError, Equatable {
  case invalidEnvelope
  case invalidType(String)
  case invalidPayload(String)

  var errorDescription: String? {
    switch self {
    case .invalidEnvelope:
      return "Packet tunnel provider message must be a JSON object."
    case .invalidType(let type):
      return "Unsupported packet tunnel provider message type: \(type)."
    case .invalidPayload(let detail):
      return "Invalid packet tunnel provider payload: \(detail)."
    }
  }
}

struct PacketTunnelProviderMessage {
  let type: String
  let payload: [String: Any]

  func data() throws -> Data {
    try JSONSerialization.data(withJSONObject: [
      "type": type,
      "payload": payload,
    ])
  }

  static func command(from data: Data) throws -> PacketTunnelProviderCommand {
    let object = try JSONSerialization.jsonObject(with: data)
    guard let envelope = object as? [String: Any] else {
      throw PacketTunnelProviderMessageError.invalidEnvelope
    }
    guard let type = envelope["type"] as? String, !type.isEmpty else {
      throw PacketTunnelProviderMessageError.invalidPayload("type is required")
    }
    guard let payload = envelope["payload"] as? [String: Any] else {
      throw PacketTunnelProviderMessageError.invalidPayload("payload is required")
    }
    switch type {
    case "create":
      return .create(try PacketTunnelCreatePayload(payload: payload))
    case "write":
      return .write(try PacketTunnelWritePayload(payload: payload))
    case "drain":
      return .drain(try PacketTunnelDrainPayload(payload: payload))
    default:
      throw PacketTunnelProviderMessageError.invalidType(type)
    }
  }
}

enum PacketTunnelProviderCommand: Equatable {
  case create(PacketTunnelCreatePayload)
  case write(PacketTunnelWritePayload)
  case drain(PacketTunnelDrainPayload)
}

enum PacketTunnelProviderRuntimeError: Error, LocalizedError, Equatable {
  case missingStartMessage
  case unexpectedStartCommand
  case unexpectedAppMessage
  case inactiveInterface(String)
  case unsupportedPacketProtocol
  case packetWriteFailed
  case providerUnavailable
  case startCancelled
  /// A provider restart cannot issue a read until the previous physical read retires.
  case previousReadPending

  var errorDescription: String? {
    switch self {
    case .missingStartMessage:
      return "Packet tunnel start options did not include manytierMessage."
    case .unexpectedStartCommand:
      return "Packet tunnel start expected a create message."
    case .unexpectedAppMessage:
      return "Packet tunnel app message expected a write message."
    case .inactiveInterface(let interfaceId):
      return "Packet tunnel interface is not active: \(interfaceId)."
    case .unsupportedPacketProtocol:
      return "Packet tunnel write packet is not IPv4 or IPv6."
    case .packetWriteFailed:
      return "Packet tunnel packet flow rejected the packet."
    case .providerUnavailable:
      return "Packet tunnel provider is unavailable."
    case .startCancelled:
      return "Packet tunnel start was stopped or superseded."
    case .previousReadPending:
      return "A packet read from a previous start is still pending. Retry after it completes or use a new provider instance."
    }
  }
}

typealias PacketTunnelNetworkSettingsApplier = (
  NEPacketTunnelNetworkSettings,
  @escaping (Error?) -> Void
) -> Void
typealias PacketTunnelPacketWriter = (Data, NSNumber) -> Bool

final class PacketTunnelProviderRuntime {
  /// Packets held for the app between drains; older ones are dropped
  /// beyond this so a stalled app cannot grow the extension without bound.
  static let maxQueuedOutboundPackets = 1024

  // `receivePacketFlowPackets` runs on the packet flow's queue while
  // `handleAppMessage`/`stop` run on the provider's XPC queue, so the
  // interface id and the queue are only touched under the lock.
  private let stateLock = NSLock()
  private var activeInterfaceIdStorage: String?
  private var outboundPackets: [PacketTunnelOutboundPacket] = []

  // One current token, with no history or wrapping generation counter. A held
  // settings callback owns its token. Its one-shot guard outlives the runtime.
  private final class PendingStart {
    private let lock = NSLock()
    private var completed = false

    func claimCompletion() -> Bool {
      lock.lock()
      defer { lock.unlock() }
      guard !completed else { return false }
      completed = true
      return true
    }
  }
  private var pendingStart: PendingStart?

  var activeInterfaceId: String? {
    stateLock.lock()
    defer { stateLock.unlock() }
    return activeInterfaceIdStorage
  }

  func start(
    options: [String: NSObject]?,
    applySettings: @escaping PacketTunnelNetworkSettingsApplier,
    completion: @escaping (Error?) -> Void
  ) {
    guard let messageData = packetTunnelMessageData(options?["manytierMessage"]) else {
      completion(PacketTunnelProviderRuntimeError.missingStartMessage)
      return
    }

    do {
      let command = try PacketTunnelProviderMessage.command(from: messageData)
      guard case .create(let payload) = command else {
        completion(PacketTunnelProviderRuntimeError.unexpectedStartCommand)
        return
      }
      let settings = try payload.networkSettings()
      let pending = PendingStart()
      stateLock.lock()
      pendingStart = pending
      stateLock.unlock()

      applySettings(settings) { [weak self] error in
        guard pending.claimCompletion() else { return }
        guard let self else {
          completion(PacketTunnelProviderRuntimeError.providerUnavailable)
          return
        }
        self.stateLock.lock()
        let result: Error?
        if self.pendingStart === pending {
          self.pendingStart = nil
          if error == nil {
            self.activeInterfaceIdStorage = payload.interfaceName
          }
          result = error
        } else {
          result = PacketTunnelProviderRuntimeError.startCancelled
        }
        self.stateLock.unlock()
        // In particular, stale success must not start the provider's read loop.
        // Callers may reenter the runtime, so never invoke them under the lock.
        completion(result)
      }
    } catch {
      completion(error)
    }
  }

  func handleAppMessage(
    _ data: Data,
    writePacket: PacketTunnelPacketWriter
  ) -> Result<Data?, Error> {
    do {
      let command = try PacketTunnelProviderMessage.command(from: data)
      switch command {
      case .write(let payload):
        try handleWrite(payload, writePacket: writePacket)
        return .success(nil)
      case .drain(let payload):
        return .success(try handleDrain(payload))
      case .create:
        return .failure(PacketTunnelProviderRuntimeError.unexpectedAppMessage)
      }
    } catch {
      return .failure(error)
    }
  }

  func receivePacketFlowPackets(_ packets: [Data], protocols: [NSNumber]) {
    stateLock.lock()
    defer { stateLock.unlock() }
    guard activeInterfaceIdStorage != nil else {
      return
    }
    for (packet, protocolFamily) in zip(packets, protocols) where !packet.isEmpty {
      outboundPackets.append(PacketTunnelOutboundPacket(
        packet: [UInt8](packet),
        protocolFamily: protocolFamily
      ))
    }
    let overflow = outboundPackets.count - Self.maxQueuedOutboundPackets
    if overflow > 0 {
      outboundPackets.removeFirst(overflow)
    }
  }

  func stop() {
    stateLock.lock()
    defer { stateLock.unlock() }
    pendingStart = nil
    activeInterfaceIdStorage = nil
    outboundPackets.removeAll()
  }

  func responseData(for result: Result<Data?, Error>) -> Data? {
    switch result {
    case .success(let data):
      return data
    case .failure(let error):
      return try? JSONSerialization.data(withJSONObject: [
        "error": "\(error)",
      ])
    }
  }

  private func handleWrite(
    _ payload: PacketTunnelWritePayload,
    writePacket: PacketTunnelPacketWriter
  ) throws {
    guard activeInterfaceId == payload.interfaceId else {
      throw PacketTunnelProviderRuntimeError.inactiveInterface(payload.interfaceId)
    }
    guard let protocolFamily = payload.protocolFamily else {
      throw PacketTunnelProviderRuntimeError.unsupportedPacketProtocol
    }
    guard writePacket(Data(payload.packet), protocolFamily) else {
      throw PacketTunnelProviderRuntimeError.packetWriteFailed
    }
  }

  private func handleDrain(_ payload: PacketTunnelDrainPayload) throws -> Data {
    stateLock.lock()
    guard activeInterfaceIdStorage == payload.interfaceId else {
      stateLock.unlock()
      throw PacketTunnelProviderRuntimeError.inactiveInterface(payload.interfaceId)
    }
    let packets = outboundPackets
    outboundPackets.removeAll()
    stateLock.unlock()
    return try PacketTunnelDrainResponse(
      interfaceId: payload.interfaceId,
      networkIdHex: payload.networkIdHex,
      packets: packets
    ).data()
  }
}

typealias PacketTunnelPacketReader = (@escaping ([Data], [NSNumber]) -> Void) -> Void

protocol PacketTunnelProviderExecutor: AnyObject {
  /// Enqueue for serial execution, never inline (including reentrant calls).
  func enqueue(_ work: @escaping () -> Void)
}

final class DispatchPacketTunnelProviderExecutor: PacketTunnelProviderExecutor {
  private let queue = DispatchQueue(label: "com.manytier.packet-tunnel.lifecycle")

  func enqueue(_ work: @escaping () -> Void) {
    queue.async { work() }
  }
}

/// Owns provider lifecycle ordering independently of Apple's callback queues.
/// Only the executor touches generation/read state; runtime callbacks hold no locks.
final class PacketTunnelProviderCoordinator {
  private final class Generation {
    let readPackets: PacketTunnelPacketReader
    var ready = false
    var completed = false

    init(readPackets: @escaping PacketTunnelPacketReader) {
      self.readPackets = readPackets
    }
  }

  private final class Read {
    let generation: Generation

    init(generation: Generation) { self.generation = generation }
  }

  private let runtime: PacketTunnelProviderRuntime
  private let executor: PacketTunnelProviderExecutor
  private var generation: Generation?
  // A stop does not cancel Apple's pending read. Keep this slot occupied across
  // generations until its callback arrives; a blocked restart must fail closed.
  private var outstandingRead: Read?

  init(
    runtime: PacketTunnelProviderRuntime = PacketTunnelProviderRuntime(),
    executor: PacketTunnelProviderExecutor = DispatchPacketTunnelProviderExecutor()
  ) {
    self.runtime = runtime
    self.executor = executor
  }

  func start(
    options: [String: NSObject]?,
    applySettings: @escaping PacketTunnelNetworkSettingsApplier,
    readPackets: @escaping PacketTunnelPacketReader,
    completion: @escaping (Error?) -> Void
  ) {
    executor.enqueue { [self] in
      let current = Generation(readPackets: readPackets)
      generation = current
      runtime.stop() // A new provider generation cannot inherit old packets/state.
      let executor = self.executor
      runtime.start(
        options: options,
        applySettings: { settings, finishSettings in
          applySettings(settings) { error in
            executor.enqueue { finishSettings(error) }
          }
        },
        completion: { [weak self] error in
          executor.enqueue { [weak self] in
            guard !current.completed else { return }
            current.completed = true
            guard let self else {
              completion(PacketTunnelProviderRuntimeError.providerUnavailable)
              return
            }
            guard self.generation === current else {
              completion(PacketTunnelProviderRuntimeError.startCancelled)
              return
            }
            if let error {
              self.generation = nil
              self.runtime.stop()
              completion(error)
              return
            }
            guard self.outstandingRead == nil else {
              self.generation = nil
              self.runtime.stop()
              completion(PacketTunnelProviderRuntimeError.previousReadPending)
              return
            }
            current.ready = true
            self.readIfNeeded()
            completion(nil)
          }
        }
      )
    }
  }

  func stop(completion: @escaping () -> Void) {
    executor.enqueue { [self] in
      generation = nil
      runtime.stop()
      completion()
    }
  }

  func handleAppMessage(
    _ data: Data,
    writePacket: @escaping PacketTunnelPacketWriter,
    completion: ((Data?) -> Void)?
  ) {
    executor.enqueue { [self] in
      let result = runtime.handleAppMessage(data, writePacket: writePacket)
      completion?(runtime.responseData(for: result))
    }
  }

  private func readIfNeeded() {
    guard outstandingRead == nil, let current = generation, current.ready else { return }
    let read = Read(generation: current)
    outstandingRead = read
    let executor = self.executor
    current.readPackets { [weak self] packets, protocols in
      executor.enqueue { [weak self] in
        guard let self, self.outstandingRead === read else { return }
        self.outstandingRead = nil
        if self.generation === read.generation {
          self.runtime.receivePacketFlowPackets(packets, protocols: protocols)
          self.readIfNeeded()
        }
        // An obsolete callback only retires its slot and drops its packets.
        // A rejected generation stays stopped; the caller must explicitly retry.
      }
    }
  }
}

class ManyTierPacketTunnelProvider: NEPacketTunnelProvider {
  private let coordinator = PacketTunnelProviderCoordinator()

  override func startTunnel(
    options: [String: NSObject]?,
    completionHandler: @escaping (Error?) -> Void
  ) {
    coordinator.start(
      options: options,
      applySettings: { [weak self] settings, completion in
        guard let self else {
          completion(PacketTunnelProviderRuntimeError.providerUnavailable)
          return
        }
        self.setTunnelNetworkSettings(settings, completionHandler: completion)
      },
      readPackets: { [weak self] completion in
        self?.packetFlow.readPackets(completionHandler: completion)
      },
      completion: completionHandler
    )
  }

  override func stopTunnel(
    with reason: NEProviderStopReason,
    completionHandler: @escaping () -> Void
  ) {
    coordinator.stop(completion: completionHandler)
  }

  override func handleAppMessage(
    _ messageData: Data,
    completionHandler: ((Data?) -> Void)? = nil
  ) {
    coordinator.handleAppMessage(
      messageData,
      writePacket: { [weak self] packet, protocolFamily in
        self?.packetFlow.writePackets([packet], withProtocols: [protocolFamily]) ?? false
      },
      completion: completionHandler
    )
  }
}

struct PacketTunnelCreatePayload: Equatable {
  static let tunnelRemoteAddress = "127.0.0.1"

  let networkIdHex: String
  let interfaceName: String
  let nodeAddress: [UInt8]
  let dictData: [UInt8]
  let mtu: Int?
  let managedAddresses: [PacketTunnelAddressPayload]
  let routes: [PacketTunnelRoutePayload]

  init(payload: [String: Any]) throws {
    networkIdHex = try packetTunnelString(payload["networkIdHex"], name: "networkIdHex")
    interfaceName = try packetTunnelString(payload["interfaceName"], name: "interfaceName")
    nodeAddress = try packetTunnelBytes(payload["nodeAddress"], name: "nodeAddress")
    dictData = try packetTunnelBytes(payload["dictData"], name: "dictData")
    mtu = try packetTunnelOptionalInt(payload["mtu"], name: "mtu")
    managedAddresses = try packetTunnelAddressList(payload["managedAddresses"], name: "managedAddresses")
    routes = try packetTunnelRouteList(payload["routes"], name: "routes")
  }

  func networkSettings() throws -> NEPacketTunnelNetworkSettings {
    let settings = NEPacketTunnelNetworkSettings(
      tunnelRemoteAddress: PacketTunnelCreatePayload.tunnelRemoteAddress
    )
    if let mtu {
      settings.mtu = NSNumber(value: mtu)
    }

    let ipv4Addresses = managedAddresses.filter { $0.family == "ipv4" }
    if !ipv4Addresses.isEmpty {
      let addresses = try ipv4Addresses.map { try $0.requiredAddress() }
      let subnetMasks = try ipv4Addresses.map { try packetTunnelIPv4SubnetMask(prefixLength: $0.requiredPrefixLength()) }
      let ipv4Settings = NEIPv4Settings(addresses: addresses, subnetMasks: subnetMasks)
      let includedRoutes = try routes.compactMap { try $0.ipv4Route() }
      if !includedRoutes.isEmpty {
        ipv4Settings.includedRoutes = includedRoutes
      }
      settings.ipv4Settings = ipv4Settings
    }

    let ipv6Addresses = managedAddresses.filter { $0.family == "ipv6" }
    if !ipv6Addresses.isEmpty {
      let addresses = try ipv6Addresses.map { try $0.requiredAddress() }
      let prefixes = try ipv6Addresses.map { NSNumber(value: try $0.requiredPrefixLength()) }
      let ipv6Settings = NEIPv6Settings(addresses: addresses, networkPrefixLengths: prefixes)
      let includedRoutes = try routes.compactMap { try $0.ipv6Route() }
      if !includedRoutes.isEmpty {
        ipv6Settings.includedRoutes = includedRoutes
      }
      settings.ipv6Settings = ipv6Settings
    }

    if settings.ipv4Settings == nil && settings.ipv6Settings == nil {
      throw PacketTunnelProviderMessageError.invalidPayload(
        "at least one managed IPv4 or IPv6 address is required"
      )
    }

    return settings
  }
}

struct PacketTunnelAddressPayload: Equatable {
  let family: String
  let address: String?
  let prefixLength: Int?
  let bytes: [UInt8]

  init(payload: [String: Any]) throws {
    family = try packetTunnelString(payload["family"], name: "family")
    address = packetTunnelOptionalString(payload["address"])
    prefixLength = try packetTunnelOptionalInt(payload["prefixLength"], name: "prefixLength")
    bytes = try packetTunnelBytes(payload["bytes"], name: "bytes")
  }

  func requiredAddress() throws -> String {
    guard let address, !address.isEmpty else {
      throw PacketTunnelProviderMessageError.invalidPayload("address is required")
    }
    return address
  }

  func requiredPrefixLength() throws -> Int {
    guard let prefixLength else {
      throw PacketTunnelProviderMessageError.invalidPayload("prefixLength is required")
    }
    return prefixLength
  }
}

struct PacketTunnelRoutePayload: Equatable {
  let target: PacketTunnelAddressPayload
  let gateway: PacketTunnelAddressPayload?
  let flags: Int?

  init(payload: [String: Any]) throws {
    guard let targetPayload = payload["target"] as? [String: Any] else {
      throw PacketTunnelProviderMessageError.invalidPayload("route target is required")
    }
    target = try PacketTunnelAddressPayload(payload: targetPayload)
    if let gatewayPayload = payload["gateway"] as? [String: Any] {
      gateway = try PacketTunnelAddressPayload(payload: gatewayPayload)
    } else {
      gateway = nil
    }
    flags = try packetTunnelOptionalInt(payload["flags"], name: "flags")
  }

  func ipv4Route() throws -> NEIPv4Route? {
    guard target.family == "ipv4" else {
      return nil
    }
    let route = NEIPv4Route(
      destinationAddress: try target.requiredAddress(),
      subnetMask: try packetTunnelIPv4SubnetMask(prefixLength: target.requiredPrefixLength())
    )
    route.gatewayAddress = try gateway?.requiredAddress()
    return route
  }

  func ipv6Route() throws -> NEIPv6Route? {
    guard target.family == "ipv6" else {
      return nil
    }
    let route = NEIPv6Route(
      destinationAddress: try target.requiredAddress(),
      networkPrefixLength: NSNumber(value: try target.requiredPrefixLength())
    )
    route.gatewayAddress = try gateway?.requiredAddress()
    return route
  }
}

struct PacketTunnelWritePayload: Equatable {
  let interfaceId: String
  let networkIdHex: String
  let packet: [UInt8]

  init(payload: [String: Any]) throws {
    interfaceId = try packetTunnelString(payload["interfaceId"], name: "interfaceId")
    networkIdHex = try packetTunnelString(payload["networkIdHex"], name: "networkIdHex")
    packet = try packetTunnelBytes(payload["packet"], name: "packet")
    guard !packet.isEmpty else {
      throw PacketTunnelProviderMessageError.invalidPayload("packet is required")
    }
  }

  var protocolFamily: NSNumber? {
    guard let firstByte = packet.first else {
      return nil
    }
    switch firstByte >> 4 {
    case 4:
      return NSNumber(value: AF_INET)
    case 6:
      return NSNumber(value: AF_INET6)
    default:
      return nil
    }
  }
}

struct PacketTunnelDrainPayload: Equatable {
  let interfaceId: String
  let networkIdHex: String?

  init(payload: [String: Any]) throws {
    interfaceId = try packetTunnelString(payload["interfaceId"], name: "interfaceId")
    networkIdHex = packetTunnelOptionalString(payload["networkIdHex"])
  }
}

struct PacketTunnelOutboundPacket: Equatable {
  let packet: [UInt8]
  let protocolFamily: NSNumber

  init(packet: [UInt8], protocolFamily: NSNumber) {
    self.packet = packet
    self.protocolFamily = protocolFamily
  }

  init(payload: [String: Any]) throws {
    packet = try packetTunnelBytes(payload["packet"], name: "packet")
    protocolFamily = NSNumber(
      value: try packetTunnelInt(payload["protocolFamily"], name: "protocolFamily")
    )
  }

  var payload: [String: Any] {
    [
      "packet": packet.map(Int.init),
      "protocolFamily": protocolFamily.intValue,
    ]
  }
}

struct PacketTunnelDrainResponse: Equatable {
  let interfaceId: String
  let networkIdHex: String?
  let packets: [PacketTunnelOutboundPacket]

  init(
    interfaceId: String,
    networkIdHex: String?,
    packets: [PacketTunnelOutboundPacket]
  ) {
    self.interfaceId = interfaceId
    self.networkIdHex = networkIdHex
    self.packets = packets
  }

  init(data: Data) throws {
    let object = try JSONSerialization.jsonObject(with: data)
    guard let payload = object as? [String: Any] else {
      throw PacketTunnelProviderMessageError.invalidPayload("drain response must be an object")
    }
    interfaceId = try packetTunnelString(payload["interfaceId"], name: "interfaceId")
    networkIdHex = packetTunnelOptionalString(payload["networkIdHex"])
    packets = try packetTunnelOutboundPacketList(payload["packets"], name: "packets")
  }

  func data() throws -> Data {
    var payload: [String: Any] = [
      "interfaceId": interfaceId,
      "packets": packets.map(\.payload),
    ]
    if let networkIdHex {
      payload["networkIdHex"] = networkIdHex
    }
    return try JSONSerialization.data(withJSONObject: payload)
  }
}

func packetTunnelIPv4SubnetMask(prefixLength: Int) throws -> String {
  guard (0...32).contains(prefixLength) else {
    throw PacketTunnelProviderMessageError.invalidPayload("IPv4 prefixLength must be 0...32")
  }
  let mask: UInt32 = prefixLength == 0 ? 0 : UInt32.max << UInt32(32 - prefixLength)
  return [
    UInt8((mask >> 24) & 0xff),
    UInt8((mask >> 16) & 0xff),
    UInt8((mask >> 8) & 0xff),
    UInt8(mask & 0xff),
  ].map(String.init).joined(separator: ".")
}

private func packetTunnelString(_ value: Any?, name: String) throws -> String {
  guard let string = value as? String, !string.isEmpty else {
    throw PacketTunnelProviderMessageError.invalidPayload("\(name) is required")
  }
  return string
}

private func packetTunnelMessageData(_ value: Any?) -> Data? {
  if let data = value as? Data {
    return data
  }
  if let data = value as? NSData {
    return data as Data
  }
  return nil
}

private func packetTunnelOptionalString(_ value: Any?) -> String? {
  if value is NSNull {
    return nil
  }
  return value as? String
}

private func packetTunnelInt(_ value: Any?, name: String) throws -> Int {
  if let int = value as? Int {
    return int
  }
  if let number = value as? NSNumber {
    return number.intValue
  }
  throw PacketTunnelProviderMessageError.invalidPayload("\(name) must be an integer")
}

private func packetTunnelOptionalInt(_ value: Any?, name: String) throws -> Int? {
  if value == nil || value is NSNull {
    return nil
  }
  if let int = value as? Int {
    return int
  }
  if let number = value as? NSNumber {
    return number.intValue
  }
  throw PacketTunnelProviderMessageError.invalidPayload("\(name) must be an integer")
}

private func packetTunnelBytes(_ value: Any?, name: String) throws -> [UInt8] {
  guard let values = value as? [Any] else {
    throw PacketTunnelProviderMessageError.invalidPayload("\(name) must be a byte array")
  }
  return try values.map { value in
    if let int = value as? Int, (0...255).contains(int) {
      return UInt8(int)
    }
    if let number = value as? NSNumber {
      let int = number.intValue
      if (0...255).contains(int) {
        return UInt8(int)
      }
    }
    throw PacketTunnelProviderMessageError.invalidPayload("\(name) contains a non-byte value")
  }
}

private func packetTunnelAddressList(_ value: Any?, name: String) throws -> [PacketTunnelAddressPayload] {
  guard let values = value as? [Any] else {
    throw PacketTunnelProviderMessageError.invalidPayload("\(name) must be an array")
  }
  return try values.map { value in
    guard let payload = value as? [String: Any] else {
      throw PacketTunnelProviderMessageError.invalidPayload("\(name) entries must be objects")
    }
    return try PacketTunnelAddressPayload(payload: payload)
  }
}

private func packetTunnelOutboundPacketList(_ value: Any?, name: String) throws -> [PacketTunnelOutboundPacket] {
  guard let values = value as? [Any] else {
    throw PacketTunnelProviderMessageError.invalidPayload("\(name) must be an array")
  }
  return try values.map { value in
    guard let payload = value as? [String: Any] else {
      throw PacketTunnelProviderMessageError.invalidPayload("\(name) entries must be objects")
    }
    return try PacketTunnelOutboundPacket(payload: payload)
  }
}

private func packetTunnelRouteList(_ value: Any?, name: String) throws -> [PacketTunnelRoutePayload] {
  guard let values = value as? [Any] else {
    throw PacketTunnelProviderMessageError.invalidPayload("\(name) must be an array")
  }
  return try values.map { value in
    guard let payload = value as? [String: Any] else {
      throw PacketTunnelProviderMessageError.invalidPayload("\(name) entries must be objects")
    }
    return try PacketTunnelRoutePayload(payload: payload)
  }
}
