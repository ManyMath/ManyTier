import Cocoa
import Darwin
import FlutterMacOS
import NetworkExtension
import XCTest
@testable import manytier_app

class RunnerTests: XCTestCase {

  func testVirtualNetworkRequestParsesFlutterPayload() {
    let request = VirtualNetworkRequest(arguments: [
      "networkIdHex": "8056c2e21c000001",
      "interfaceName": "zt00000100da4a",
      "nodeAddress": FlutterStandardTypedData(bytes: Data([0xfa, 0xa9, 0x00, 0xda, 0x4a])),
      "dictData": FlutterStandardTypedData(bytes: Data([1, 2, 3])),
      "mtu": NSNumber(value: 1280),
      "managedAddresses": [
        [
          "family": "ipv4",
          "address": "10.147.20.7",
          "prefixLength": NSNumber(value: 24),
          "bytes": FlutterStandardTypedData(bytes: Data([10, 147, 20, 7])),
        ],
        [
          "family": "ipv6",
          "address": "fd00::7",
          "prefixLength": NSNumber(value: 64),
          "bytes": FlutterStandardTypedData(bytes: Data([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7])),
        ],
      ],
      "routes": [
        [
          "target": [
            "family": "ipv4",
            "address": "10.147.20.0",
            "prefixLength": NSNumber(value: 24),
            "bytes": FlutterStandardTypedData(bytes: Data([10, 147, 20, 0])),
          ],
          "gateway": [
            "family": "ipv4",
            "address": "10.147.20.1",
            "prefixLength": NSNumber(value: 0),
            "bytes": FlutterStandardTypedData(bytes: Data([10, 147, 20, 1])),
          ],
          "flags": NSNumber(value: 3),
        ],
      ],
    ])

    XCTAssertEqual(request.networkIdHex, "8056c2e21c000001")
    XCTAssertEqual(request.interfaceName, "zt00000100da4a")
    XCTAssertEqual(request.nodeAddress, [0xfa, 0xa9, 0x00, 0xda, 0x4a])
    XCTAssertEqual(request.dictData, [1, 2, 3])
    XCTAssertEqual(request.mtu, 1280)
    XCTAssertEqual(request.managedAddresses.count, 2)
    XCTAssertEqual(request.managedAddresses[0].family, "ipv4")
    XCTAssertEqual(request.managedAddresses[0].address, "10.147.20.7")
    XCTAssertEqual(request.managedAddresses[0].prefixLength, 24)
    XCTAssertEqual(request.managedAddresses[0].bytes, [10, 147, 20, 7])
    XCTAssertEqual(request.managedAddresses[1].family, "ipv6")
    XCTAssertEqual(request.managedAddresses[1].prefixLength, 64)
    XCTAssertEqual(request.routes.count, 1)
    XCTAssertEqual(request.routes[0].target.address, "10.147.20.0")
    XCTAssertEqual(request.routes[0].gateway?.address, "10.147.20.1")
    XCTAssertEqual(request.routes[0].flags, 3)

    let details = request.details
    XCTAssertEqual(details["networkIdHex"] as? String, "8056c2e21c000001")
    XCTAssertEqual(details["interfaceName"] as? String, "zt00000100da4a")
    XCTAssertEqual(details["mtu"] as? Int, 1280)
    XCTAssertEqual(details["nodeAddressLength"] as? Int, 5)
    XCTAssertEqual(details["dictDataLength"] as? Int, 3)
    XCTAssertEqual(details["managedAddressCount"] as? Int, 2)
    XCTAssertEqual(details["routeCount"] as? Int, 1)
  }

  func testUnsupportedAdapterReportsPacketTunnelRequirement() {
    let adapter = UnsupportedVirtualNetworkAdapter()

    XCTAssertEqual(adapter.supportDetails["supported"] as? Bool, false)
    XCTAssertEqual(adapter.supportDetails["platform"] as? String, "macos")
    XCTAssertEqual(
      adapter.supportDetails["requiredHandler"] as? String,
      "NetworkExtension packet tunnel provider"
    )
    XCTAssertEqual(
      adapter.supportDetails["reason"] as? String,
      macOSVirtualNetworkUnsupportedMessage
    )
  }

  func testUnsupportedAdapterCreateIncludesRequestDetails() {
    let adapter = UnsupportedVirtualNetworkAdapter()
    let request = VirtualNetworkRequest(arguments: [
      "networkIdHex": "8056c2e21c000001",
      "interfaceName": "zt00000100da4a",
      "mtu": NSNumber(value: 1280),
      "managedAddresses": [
        [
          "family": "ipv4",
          "address": "10.147.20.7",
          "prefixLength": NSNumber(value: 24),
          "bytes": FlutterStandardTypedData(bytes: Data([10, 147, 20, 7])),
        ],
      ],
    ])

    let result = waitForCreate(adapter, request: request)
    guard case .failure(let error as VirtualNetworkAdapterError) = result else {
      return XCTFail("Expected VirtualNetworkAdapterError, got \(result)")
    }
    XCTAssertEqual(error.code, "unsupported")
    XCTAssertEqual(error.message, macOSVirtualNetworkUnsupportedMessage)
    let details = error.details as? [String: Any]
    XCTAssertEqual(details?["networkIdHex"] as? String, "8056c2e21c000001")
    XCTAssertEqual(details?["interfaceName"] as? String, "zt00000100da4a")
    XCTAssertEqual(details?["mtu"] as? Int, 1280)
    XCTAssertEqual(details?["managedAddressCount"] as? Int, 1)
  }

  func testUnsupportedAdapterWriteIncludesPacketDetails() {
    let adapter = UnsupportedVirtualNetworkAdapter()
    let packet = VirtualNetworkPacket(arguments: [
      "interfaceId": "native-1",
      "networkIdHex": "8056c2e21c000001",
      "packet": FlutterStandardTypedData(bytes: Data([0x45, 0, 0, 20])),
    ])

    let result = waitForWrite(adapter, packet: packet)
    guard case .failure(let error as VirtualNetworkAdapterError) = result else {
      return XCTFail("Expected VirtualNetworkAdapterError, got \(result)")
    }
    XCTAssertEqual(error.code, "not_available")
    XCTAssertEqual(error.message, "No macOS virtual network interface is active.")
    let details = error.details as? [String: Any]
    XCTAssertEqual(details?["interfaceId"] as? String, "native-1")
    XCTAssertEqual(details?["networkIdHex"] as? String, "8056c2e21c000001")
    XCTAssertEqual(details?["packetLength"] as? Int, 4)
  }

  func testPacketTunnelAdapterReportsSupportOnlyWhenConfigured() {
    let missing = PacketTunnelVirtualNetworkAdapter(
      configuration: PacketTunnelConfiguration(providerBundleIdentifier: nil),
      store: FakePacketTunnelManagerStore()
    )
    XCTAssertEqual(missing.supportDetails["supported"] as? Bool, false)
    XCTAssertEqual(
      missing.supportDetails["reason"] as? String,
      "ManyTierPacketTunnelProviderBundleIdentifier is not configured."
    )

    let configured = PacketTunnelVirtualNetworkAdapter(
      configuration: PacketTunnelConfiguration(
        providerBundleIdentifier: "com.manytier.manytierApp.PacketTunnel"
      ),
      store: FakePacketTunnelManagerStore()
    )
    XCTAssertEqual(configured.supportDetails["supported"] as? Bool, true)
    XCTAssertEqual(
      configured.supportDetails["providerBundleIdentifier"] as? String,
      "com.manytier.manytierApp.PacketTunnel"
    )
  }

  func testPacketTunnelAdapterStartsManagerWithCreateMessage() {
    let store = FakePacketTunnelManagerStore()
    let drainScheduler = FakePacketTunnelDrainScheduler()
    let adapter = PacketTunnelVirtualNetworkAdapter(
      configuration: PacketTunnelConfiguration(
        providerBundleIdentifier: "com.manytier.manytierApp.PacketTunnel"
      ),
      store: store,
      drainScheduler: drainScheduler
    )

    let result = waitForCreate(adapter, request: fullRequest())

    guard case .success(let value) = result,
          let response = value as? [String: String] else {
      return XCTFail("Expected create success, got \(result)")
    }
    XCTAssertEqual(response["interfaceId"], "zt00000100da4a")
    XCTAssertEqual(store.providerBundleIdentifiers, [
      "com.manytier.manytierApp.PacketTunnel",
    ])

    let message = store.manager.startedMessage()
    XCTAssertEqual(message["type"] as? String, "create")
    let payload = message["payload"] as? [String: Any]
    XCTAssertEqual(payload?["networkIdHex"] as? String, "8056c2e21c000001")
    XCTAssertEqual(payload?["interfaceName"] as? String, "zt00000100da4a")
    XCTAssertEqual(payload?["nodeAddress"] as? [Int], [0xfa, 0xa9, 0, 0xda, 0x4a])
    XCTAssertEqual(payload?["dictData"] as? [Int], [1, 2, 3])
    XCTAssertEqual(payload?["mtu"] as? Int, 1280)
    XCTAssertEqual((payload?["managedAddresses"] as? [[String: Any]])?.count, 2)
    XCTAssertEqual((payload?["routes"] as? [[String: Any]])?.count, 1)
    XCTAssertEqual(drainScheduler.timers.count, 1)
  }

  func testPacketTunnelAdapterSendsWriteMessages() {
    let store = FakePacketTunnelManagerStore()
    let adapter = PacketTunnelVirtualNetworkAdapter(
      configuration: PacketTunnelConfiguration(
        providerBundleIdentifier: "com.manytier.manytierApp.PacketTunnel"
      ),
      store: store,
      drainScheduler: FakePacketTunnelDrainScheduler()
    )
    _ = waitForCreate(adapter, request: fullRequest())

    let result = waitForWrite(adapter, packet: VirtualNetworkPacket(arguments: [
      "interfaceId": "zt00000100da4a",
      "networkIdHex": "8056c2e21c000001",
      "packet": FlutterStandardTypedData(bytes: Data([0x45, 0, 0, 20])),
    ]))

    guard case .success = result else {
      return XCTFail("Expected write success, got \(result)")
    }
    let message = store.manager.providerMessages.lastDictionary()
    XCTAssertEqual(message["type"] as? String, "write")
    let payload = message["payload"] as? [String: Any]
    XCTAssertEqual(payload?["interfaceId"] as? String, "zt00000100da4a")
    XCTAssertEqual(payload?["networkIdHex"] as? String, "8056c2e21c000001")
    XCTAssertEqual(payload?["packet"] as? [Int], [0x45, 0, 0, 20])
  }

  func testPacketTunnelAdapterDrainsProviderPacketsToVirtualPacketCallback() throws {
    let store = FakePacketTunnelManagerStore()
    let drainScheduler = FakePacketTunnelDrainScheduler()
    let adapter = PacketTunnelVirtualNetworkAdapter(
      configuration: PacketTunnelConfiguration(
        providerBundleIdentifier: "com.manytier.manytierApp.PacketTunnel"
      ),
      store: store,
      drainScheduler: drainScheduler,
      drainInterval: 0.25
    )
    let packetsExpectation = expectation(description: "virtual packets emitted")
    packetsExpectation.expectedFulfillmentCount = 2
    var packets: [VirtualNetworkPacket] = []
    adapter.onVirtualPacket = { packet in
      packets.append(packet)
      packetsExpectation.fulfill()
    }
    store.manager.providerMessageResponses = [
      try PacketTunnelDrainResponse(
        interfaceId: "zt00000100da4a",
        networkIdHex: "8056c2e21c000001",
        packets: [
          PacketTunnelOutboundPacket(
            packet: [0x45, 0, 0, 20],
            protocolFamily: NSNumber(value: AF_INET)
          ),
          PacketTunnelOutboundPacket(
            packet: [0x60, 0, 0, 0],
            protocolFamily: NSNumber(value: AF_INET6)
          ),
        ]
      ).data(),
    ]
    _ = waitForCreate(adapter, request: fullRequest())

    drainScheduler.timers.first?.fire()

    wait(for: [packetsExpectation], timeout: 1)
    XCTAssertEqual(drainScheduler.intervals, [0.25])
    let message = store.manager.providerMessages.lastDictionary()
    XCTAssertEqual(message["type"] as? String, "drain")
    let payload = message["payload"] as? [String: Any]
    XCTAssertEqual(payload?["interfaceId"] as? String, "zt00000100da4a")
    XCTAssertEqual(payload?["networkIdHex"] as? String, "8056c2e21c000001")
    XCTAssertEqual(packets.map(\.interfaceId), [
      "zt00000100da4a",
      "zt00000100da4a",
    ])
    XCTAssertEqual(packets.map(\.networkIdHex), [
      "8056c2e21c000001",
      "8056c2e21c000001",
    ])
    XCTAssertEqual(packets.map(\.packet), [
      [0x45, 0, 0, 20],
      [0x60, 0, 0, 0],
    ])
  }

  func testPacketTunnelAdapterSkipsOverlappingDrainRequests() {
    let store = FakePacketTunnelManagerStore()
    store.manager.holdProviderMessageCompletions = true
    let drainScheduler = FakePacketTunnelDrainScheduler()
    let adapter = PacketTunnelVirtualNetworkAdapter(
      configuration: PacketTunnelConfiguration(
        providerBundleIdentifier: "com.manytier.manytierApp.PacketTunnel"
      ),
      store: store,
      drainScheduler: drainScheduler
    )
    _ = waitForCreate(adapter, request: fullRequest())

    drainScheduler.timers.first?.fire()
    drainScheduler.timers.first?.fire()

    XCTAssertEqual(store.manager.providerMessages.count, 1)
    let message = store.manager.providerMessages.singleDictionary()
    XCTAssertEqual(message["type"] as? String, "drain")
  }

  func testPacketTunnelAdapterStopsManagerOnClose() {
    let store = FakePacketTunnelManagerStore()
    let drainScheduler = FakePacketTunnelDrainScheduler()
    let adapter = PacketTunnelVirtualNetworkAdapter(
      configuration: PacketTunnelConfiguration(
        providerBundleIdentifier: "com.manytier.manytierApp.PacketTunnel"
      ),
      store: store,
      drainScheduler: drainScheduler
    )
    _ = waitForCreate(adapter, request: fullRequest())

    adapter.closeVirtualNetwork(VirtualNetworkCloseRequest(arguments: [
      "interfaceId": "zt00000100da4a",
      "networkIdHex": "8056c2e21c000001",
    ]))

    XCTAssertEqual(store.manager.stopCalls, 1)
    XCTAssertEqual(drainScheduler.timers.first?.isCancelled, true)
    drainScheduler.timers.first?.fire()
    XCTAssertEqual(store.manager.providerMessages.count, 0)
  }

  func testPacketTunnelProviderCommandDecodesCreateMessage() throws {
    let data = try PacketTunnelProviderMessage.create(fullRequest()).data()

    let command = try PacketTunnelProviderMessage.command(from: data)

    guard case .create(let payload) = command else {
      return XCTFail("Expected create command, got \(command)")
    }
    XCTAssertEqual(payload.networkIdHex, "8056c2e21c000001")
    XCTAssertEqual(payload.interfaceName, "zt00000100da4a")
    XCTAssertEqual(payload.nodeAddress, [0xfa, 0xa9, 0, 0xda, 0x4a])
    XCTAssertEqual(payload.dictData, [1, 2, 3])
    XCTAssertEqual(payload.mtu, 1280)
    XCTAssertEqual(payload.managedAddresses.count, 2)
    XCTAssertEqual(payload.managedAddresses[0].family, "ipv4")
    XCTAssertEqual(payload.managedAddresses[0].address, "10.147.20.7")
    XCTAssertEqual(payload.managedAddresses[0].prefixLength, 24)
    XCTAssertEqual(payload.managedAddresses[1].family, "ipv6")
    XCTAssertEqual(payload.managedAddresses[1].address, "fd00::7")
    XCTAssertEqual(payload.routes.count, 1)
    XCTAssertEqual(payload.routes[0].target.address, "10.147.20.0")
    XCTAssertEqual(payload.routes[0].gateway?.address, "10.147.20.1")
  }

  func testPacketTunnelCreatePayloadBuildsNetworkSettings() throws {
    let data = try PacketTunnelProviderMessage.create(fullRequest()).data()
    let command = try PacketTunnelProviderMessage.command(from: data)

    guard case .create(let payload) = command else {
      return XCTFail("Expected create command, got \(command)")
    }
    let settings = try payload.networkSettings()

    XCTAssertEqual(settings.tunnelRemoteAddress, "127.0.0.1")
    XCTAssertEqual(settings.mtu?.intValue, 1280)
    XCTAssertEqual(settings.ipv4Settings?.addresses, ["10.147.20.7"])
    XCTAssertEqual(settings.ipv4Settings?.subnetMasks, ["255.255.255.0"])
    XCTAssertEqual(settings.ipv4Settings?.includedRoutes?.count, 1)
    let ipv4Route = settings.ipv4Settings?.includedRoutes?.first
    XCTAssertEqual(ipv4Route?.destinationAddress, "10.147.20.0")
    XCTAssertEqual(ipv4Route?.destinationSubnetMask, "255.255.255.0")
    XCTAssertEqual(ipv4Route?.gatewayAddress, "10.147.20.1")
    XCTAssertEqual(settings.ipv6Settings?.addresses, ["fd00::7"])
    XCTAssertEqual(settings.ipv6Settings?.networkPrefixLengths, [NSNumber(value: 64)])
    XCTAssertNil(settings.ipv6Settings?.includedRoutes)
  }

  func testPacketTunnelProviderCommandDecodesWriteMessageProtocolFamily() throws {
    let ipv4Data = try PacketTunnelProviderMessage.write(VirtualNetworkPacket(arguments: [
      "interfaceId": "zt00000100da4a",
      "networkIdHex": "8056c2e21c000001",
      "packet": FlutterStandardTypedData(bytes: Data([0x45, 0, 0, 20])),
    ])).data()
    let ipv6Data = try PacketTunnelProviderMessage.write(VirtualNetworkPacket(arguments: [
      "interfaceId": "zt00000100da4a",
      "networkIdHex": "8056c2e21c000001",
      "packet": FlutterStandardTypedData(bytes: Data([0x60, 0, 0, 0])),
    ])).data()

    guard case .write(let ipv4Payload) = try PacketTunnelProviderMessage.command(from: ipv4Data),
          case .write(let ipv6Payload) = try PacketTunnelProviderMessage.command(from: ipv6Data) else {
      return XCTFail("Expected write commands")
    }

    XCTAssertEqual(ipv4Payload.interfaceId, "zt00000100da4a")
    XCTAssertEqual(ipv4Payload.networkIdHex, "8056c2e21c000001")
    XCTAssertEqual(ipv4Payload.packet, [0x45, 0, 0, 20])
    XCTAssertEqual(ipv4Payload.protocolFamily, NSNumber(value: AF_INET))
    XCTAssertEqual(ipv6Payload.protocolFamily, NSNumber(value: AF_INET6))
  }

  func testPacketTunnelProviderCommandDecodesDrainMessage() throws {
    let data = try PacketTunnelProviderMessage.drain(
      interfaceId: "zt00000100da4a",
      networkIdHex: "8056c2e21c000001"
    ).data()

    let command = try PacketTunnelProviderMessage.command(from: data)

    guard case .drain(let payload) = command else {
      return XCTFail("Expected drain command, got \(command)")
    }
    XCTAssertEqual(payload.interfaceId, "zt00000100da4a")
    XCTAssertEqual(payload.networkIdHex, "8056c2e21c000001")
  }

  func testPacketTunnelProviderCommandRejectsInvalidPayloads() throws {
    let missingPayload = try JSONSerialization.data(withJSONObject: [
      "type": "create",
    ])
    let unsupportedType = try JSONSerialization.data(withJSONObject: [
      "type": "unknown",
      "payload": [:],
    ])
    let noAddresses = try JSONSerialization.data(withJSONObject: [
      "type": "create",
      "payload": [
        "networkIdHex": "8056c2e21c000001",
        "interfaceName": "zt00000100da4a",
        "nodeAddress": [0xfa, 0xa9, 0, 0xda, 0x4a],
        "dictData": [],
        "managedAddresses": [],
        "routes": [],
      ],
    ])

    XCTAssertThrowsError(try PacketTunnelProviderMessage.command(from: missingPayload)) { error in
      XCTAssertEqual(
        error as? PacketTunnelProviderMessageError,
        .invalidPayload("payload is required")
      )
    }
    XCTAssertThrowsError(try PacketTunnelProviderMessage.command(from: unsupportedType)) { error in
      XCTAssertEqual(error as? PacketTunnelProviderMessageError, .invalidType("unknown"))
    }
    guard case .create(let payload) = try PacketTunnelProviderMessage.command(from: noAddresses) else {
      return XCTFail("Expected create command")
    }
    XCTAssertThrowsError(try payload.networkSettings()) { error in
      XCTAssertEqual(
        error as? PacketTunnelProviderMessageError,
        .invalidPayload("at least one managed IPv4 or IPv6 address is required")
      )
    }
  }

  func testPacketTunnelProviderRuntimeStartAppliesSettingsAndActivatesInterface() throws {
    let runtime = PacketTunnelProviderRuntime()
    let message = try PacketTunnelProviderMessage.create(fullRequest()).data()
    var appliedSettings: NEPacketTunnelNetworkSettings?

    let error = waitForRuntimeStart(
      runtime,
      options: ["manytierMessage": message as NSData],
      applySettings: { settings, completion in
        appliedSettings = settings
        completion(nil)
      }
    )

    XCTAssertNil(error)
    XCTAssertEqual(runtime.activeInterfaceId, "zt00000100da4a")
    XCTAssertEqual(appliedSettings?.mtu?.intValue, 1280)
    XCTAssertEqual(appliedSettings?.ipv4Settings?.addresses, ["10.147.20.7"])
  }

  func testPacketTunnelProviderRuntimeRejectsSettingsCompletionAfterStop() throws {
    let runtime = PacketTunnelProviderRuntime()
    let message = try PacketTunnelProviderMessage.create(fullRequest()).data()
    var settingsCompletion: ((Error?) -> Void)?
    var results: [Error?] = []
    var readLoopStarts = 0
    runtime.start(
      options: ["manytierMessage": message as NSData],
      applySettings: { _, completion in settingsCompletion = completion }
    ) { error in
      // Mirrors the provider's success-only read-loop gate, without packetFlow.
      if error == nil { readLoopStarts += 1 }
      results.append(error)
      XCTAssertNil(runtime.activeInterfaceId) // Also checks callback lock reentry.
    }
    XCTAssertTrue(results.isEmpty)
    runtime.stop()
    let finishSettings = try XCTUnwrap(settingsCompletion)
    finishSettings(nil)

    XCTAssertNil(runtime.activeInterfaceId)
    XCTAssertEqual(results.count, 1)
    XCTAssertEqual(
      (results.first ?? nil) as? PacketTunnelProviderRuntimeError, .startCancelled
    )
    XCTAssertEqual(readLoopStarts, 0)
    finishSettings(nil)
    XCTAssertEqual(results.count, 1)
    XCTAssertNil(runtime.activeInterfaceId)
  }

  func testPacketTunnelProviderRuntimeRejectsSupersededSettingsCompletion() throws {
    // Exercise an old callback both while the new start is pending and after
    // the new start has activated its different interface.
    for completeOlderFirst in [true, false] {
      let runtime = PacketTunnelProviderRuntime()
      let oldMessage = try PacketTunnelProviderMessage.create(fullRequest()).data()
      let newMessage = try PacketTunnelProviderMessage.create(
        fullRequest(interfaceName: "zt-new")
      ).data()
      var oldSettingsCompletion: ((Error?) -> Void)?
      var newSettingsCompletion: ((Error?) -> Void)?
      var oldResults: [Error?] = []
      var newResults: [Error?] = []
      runtime.start(
        options: ["manytierMessage": oldMessage as NSData],
        applySettings: { _, completion in oldSettingsCompletion = completion }
      ) { oldResults.append($0) }
      runtime.start(
        options: ["manytierMessage": newMessage as NSData],
        applySettings: { _, completion in newSettingsCompletion = completion }
      ) { error in
        newResults.append(error)
        XCTAssertEqual(runtime.activeInterfaceId, "zt-new")
      }
      let finishOld = try XCTUnwrap(oldSettingsCompletion)
      let finishNew = try XCTUnwrap(newSettingsCompletion)
      if completeOlderFirst {
        finishOld(nil)
        XCTAssertNil(runtime.activeInterfaceId)
        XCTAssertTrue(newResults.isEmpty)
        finishNew(nil)
      } else {
        finishNew(nil)
        finishOld(nil)
      }
      XCTAssertEqual(oldResults.count, 1)
      XCTAssertEqual(
        (oldResults.first ?? nil) as? PacketTunnelProviderRuntimeError, .startCancelled
      )
      XCTAssertEqual(newResults.count, 1)
      XCTAssertNil(newResults.first ?? nil)
      XCTAssertEqual(runtime.activeInterfaceId, "zt-new")
      finishOld(nil)
      finishNew(nil)
      XCTAssertEqual(oldResults.count, 1)
      XCTAssertEqual(newResults.count, 1)
      XCTAssertEqual(runtime.activeInterfaceId, "zt-new")
    }
  }

  func testPacketTunnelProviderRuntimePreservesSettingsErrorAndAllowsRetry() throws {
    let runtime = PacketTunnelProviderRuntime()
    try startRuntime(runtime)
    let message = try PacketTunnelProviderMessage.create(
      fullRequest(interfaceName: "zt-new")
    ).data()
    let settingsError = NSError(domain: "test.settings", code: 42)
    var settingsCompletion: ((Error?) -> Void)?
    var completions = 0
    runtime.start(
      options: ["manytierMessage": message as NSData],
      applySettings: { _, completion in settingsCompletion = completion }
    ) { error in
      completions += 1
      XCTAssertTrue((error as NSError?) === settingsError)
      XCTAssertEqual(runtime.activeInterfaceId, "zt00000100da4a")
    }
    let finishSettings = try XCTUnwrap(settingsCompletion)
    finishSettings(settingsError)
    XCTAssertEqual(completions, 1)
    XCTAssertEqual(runtime.activeInterfaceId, "zt00000100da4a")

    let retryError = waitForRuntimeStart(
      runtime,
      options: ["manytierMessage": message as NSData],
      applySettings: { _, completion in completion(nil) }
    )
    XCTAssertNil(retryError)
    XCTAssertEqual(runtime.activeInterfaceId, "zt-new")
    finishSettings(nil)
    XCTAssertEqual(completions, 1)
    XCTAssertEqual(runtime.activeInterfaceId, "zt-new")
  }

  func testPacketTunnelRuntimeCompletionRemainsOneShotAfterDeallocation() throws {
    for completeBeforeRelease in [false, true] {
      var runtime: PacketTunnelProviderRuntime? = PacketTunnelProviderRuntime()
      weak var releasedRuntime = runtime
      let message = try PacketTunnelProviderMessage.create(fullRequest()).data()
      var settingsCompletion: ((Error?) -> Void)?
      let resultLock = NSLock()
      var results: [Error?] = []
      runtime?.start(
        options: ["manytierMessage": message as NSData],
        applySettings: { _, completion in settingsCompletion = completion }
      ) { error in
        resultLock.lock()
        results.append(error)
        resultLock.unlock()
      }
      let finishSettings = try XCTUnwrap(settingsCompletion)
      if completeBeforeRelease { finishSettings(nil) }
      runtime = nil
      XCTAssertNil(releasedRuntime)
      DispatchQueue.concurrentPerform(iterations: 32) { _ in finishSettings(nil) }
      XCTAssertEqual(results.count, 1)
      if completeBeforeRelease {
        XCTAssertNil(results.first ?? nil)
      } else {
        XCTAssertEqual(
          (results.first ?? nil) as? PacketTunnelProviderRuntimeError, .providerUnavailable
        )
      }
    }
  }

  func testProviderCoordinatorStopBetweenRuntimeSuccessAndProviderDelivery() throws {
    let fixture = ProviderCoordinatorFixture()
    let result = try fixture.start()
    fixture.executor.runAll() // Retain the settings callback.
    fixture.settings.completions[0](nil)
    var stopped = false
    fixture.coordinator.stop { stopped = true }
    fixture.executor.runNext() // Runtime commits success and queues its delivery behind stop.
    XCTAssertNotNil(fixture.runtime.activeInterfaceId)
    fixture.executor.runNext() // Stop wins before provider-result delivery.
    XCTAssertTrue(stopped)
    XCTAssertNil(fixture.runtime.activeInterfaceId)
    fixture.executor.runAll()
    XCTAssertEqual(result.errors.count, 1)
    XCTAssertEqual((result.errors.first ?? nil) as? PacketTunnelProviderRuntimeError, .startCancelled)
    XCTAssertEqual(fixture.flow.completions.count, 0)
  }

  func testProviderCoordinatorNewStartBetweenRuntimeSuccessAndProviderDelivery() throws {
    let fixture = ProviderCoordinatorFixture()
    let old = try fixture.start()
    fixture.executor.runAll()
    fixture.settings.completions[0](nil)
    let new = try fixture.start(interfaceName: "zt-new")
    fixture.executor.runNext() // Old runtime success, provider delivery still queued.
    fixture.executor.runNext() // New generation invalidates old success.
    fixture.executor.runAll()
    XCTAssertEqual((old.errors.first ?? nil) as? PacketTunnelProviderRuntimeError, .startCancelled)
    XCTAssertTrue(new.errors.isEmpty)
    XCTAssertNil(fixture.runtime.activeInterfaceId)
    XCTAssertEqual(fixture.flow.completions.count, 0)
    fixture.settings.completions[1](nil)
    fixture.executor.runAll()
    XCTAssertEqual(new.errors.count, 1)
    XCTAssertNil(new.errors.first ?? nil)
    XCTAssertEqual(fixture.runtime.activeInterfaceId, "zt-new")
    XCTAssertEqual(fixture.flow.completions.count, 1)
    fixture.settings.completions[0](nil) // Duplicate obsolete settings cannot restart reading.
    fixture.executor.runAll()
    XCTAssertEqual(old.errors.count, 1)
    XCTAssertEqual(fixture.flow.completions.count, 1)
  }

  func testProviderCoordinatorRejectsRestartWhileOldReadNeverReturns() throws {
    for stopBeforeRestart in [false, true] {
      let fixture = ProviderCoordinatorFixture()
      _ = try fixture.start()
      fixture.executor.runAll()
      fixture.settings.completions[0](nil)
      fixture.executor.runAll()
      if stopBeforeRestart { fixture.coordinator.stop {} }

      // Never deliver the retained old read. Every replacement must fail,
      // rather than report success for a generation that cannot issue a read.
      for attempt in 1...2 {
        let rejected = try fixture.start(interfaceName: "zt-rejected")
        fixture.executor.runAll()
        fixture.settings.completions[attempt](nil)
        fixture.executor.runAll()
        XCTAssertEqual(rejected.errors.count, 1)
        XCTAssertEqual(
          (rejected.errors.first ?? nil) as? PacketTunnelProviderRuntimeError, .previousReadPending
        )
        XCTAssertNil(fixture.runtime.activeInterfaceId)
        XCTAssertEqual(fixture.flow.completions.count, 1)
        XCTAssertEqual(fixture.flow.pending, 1)
        XCTAssertEqual(fixture.flow.maximumPending, 1)
      }
    }
  }

  func testProviderCoordinatorRequiresExplicitRetryAfterOldReadRetires() throws {
    let fixture = ProviderCoordinatorFixture()
    _ = try fixture.start()
    fixture.executor.runAll()
    fixture.settings.completions[0](nil)
    fixture.executor.runAll()
    XCTAssertEqual(fixture.flow.pending, 1)
    fixture.coordinator.stop {}
    let new = try fixture.start(interfaceName: "zt-new")
    fixture.executor.runAll()
    fixture.settings.completions[1](nil)
    fixture.executor.runAll()
    XCTAssertEqual(new.errors.count, 1)
    XCTAssertEqual((new.errors.first ?? nil) as? PacketTunnelProviderRuntimeError, .previousReadPending)
    XCTAssertNil(fixture.runtime.activeInterfaceId)
    XCTAssertEqual(fixture.flow.completions.count, 1) // Old Apple read is still outstanding.

    fixture.flow.deliver(0, packets: [Data([0x45, 1])])
    fixture.executor.runAll()
    fixture.settings.completions[1](nil) // Replaying rejected settings cannot revive that generation.
    fixture.executor.runAll()
    XCTAssertEqual(new.errors.count, 1)
    XCTAssertNil(fixture.runtime.activeInterfaceId)
    XCTAssertEqual(fixture.flow.completions.count, 1) // Retirement does not auto-restart.
    XCTAssertEqual(fixture.flow.pending, 0)

    let retry = try fixture.start(interfaceName: "zt-new")
    fixture.executor.runAll()
    fixture.settings.completions[2](nil)
    fixture.executor.runAll()
    XCTAssertEqual(retry.errors.count, 1)
    XCTAssertNil(retry.errors.first ?? nil)
    XCTAssertEqual(fixture.runtime.activeInterfaceId, "zt-new")
    XCTAssertEqual(fixture.flow.completions.count, 2) // Explicit retry can now issue its read.
    XCTAssertTrue(try fixture.drain(interfaceName: "zt-new").isEmpty) // No old packets leaked.
    fixture.flow.deliver(0, packets: [Data([0x45, 2])]) // Duplicate must not retire the new read.
    fixture.executor.runAll()
    XCTAssertEqual(fixture.flow.completions.count, 2)
    XCTAssertEqual(fixture.flow.pending, 1)
    XCTAssertEqual(fixture.runtime.activeInterfaceId, "zt-new")

    fixture.flow.deliver(1, packets: [Data([0x45, 3])])
    fixture.executor.runAll()
    XCTAssertEqual(fixture.flow.completions.count, 3)
    let packets = try fixture.drain(interfaceName: "zt-new")
    XCTAssertEqual(packets.count, 1)
    XCTAssertEqual(packets.first?["packet"] as? [Int], [0x45, 3])
    fixture.coordinator.stop {}
    fixture.executor.runAll()
    fixture.flow.deliver(2, packets: [Data([0x45, 4])])
    fixture.flow.deliver(1, packets: [Data([0x45, 5])])
    fixture.executor.runAll()
    XCTAssertNil(fixture.runtime.activeInterfaceId)
    XCTAssertEqual(fixture.flow.completions.count, 3) // Neither stopped callback rearms.
    XCTAssertEqual(fixture.flow.pending, 0)
    XCTAssertEqual(fixture.flow.maximumPending, 1)
  }

  func testProviderCoordinatorQueuesSynchronousReadCallbacks() throws {
    let fixture = ProviderCoordinatorFixture()
    fixture.flow.completeFirstReadSynchronously = true
    let result = try fixture.start()
    fixture.executor.runAll()
    fixture.settings.completions[0](nil)
    fixture.executor.runNext() // Commit settings.
    fixture.executor.runNext() // Deliver start success and issue first read.
    XCTAssertEqual(result.errors.count, 1)
    XCTAssertEqual(fixture.flow.completions.count, 1) // No recursive read in this event.
    fixture.executor.runAll()
    XCTAssertEqual(fixture.flow.completions.count, 2)
    XCTAssertEqual(fixture.flow.maximumPending, 1)
  }

  func testProviderCoordinatorPreservesSettingsErrorAndAllowsCompletionReentry() throws {
    let fixture = ProviderCoordinatorFixture()
    let settingsError = NSError(domain: "test.provider.settings", code: 1)
    var stopped = false
    let result = try fixture.start { error in
      XCTAssertTrue((error as NSError?) === settingsError)
      XCTAssertNil(fixture.runtime.activeInterfaceId) // Completion is outside the runtime lock.
      fixture.coordinator.stop { stopped = true } // Enqueued, never inline.
      XCTAssertFalse(stopped)
    }
    fixture.executor.runAll()
    fixture.settings.completions[0](settingsError)
    fixture.executor.runAll()
    XCTAssertEqual(result.errors.count, 1)
    XCTAssertTrue(stopped)
    XCTAssertEqual(fixture.flow.completions.count, 0)
    let retry = try fixture.start(interfaceName: "zt-new")
    fixture.executor.runAll()
    fixture.settings.completions[1](nil)
    fixture.executor.runAll()
    XCTAssertEqual(retry.errors.count, 1)
    XCTAssertNil(retry.errors.first ?? nil)
    XCTAssertEqual(fixture.flow.completions.count, 1)
  }

  func testProviderCoordinatorProcessesMessagesWithoutReplyAndOrdersStop() throws {
    let fixture = ProviderCoordinatorFixture()
    _ = try fixture.start()
    fixture.executor.runAll()
    fixture.settings.completions[0](nil)
    fixture.executor.runAll()
    let message = try PacketTunnelProviderMessage.write(VirtualNetworkPacket(arguments: [
      "interfaceId": "zt00000100da4a",
      "networkIdHex": "8056c2e21c000001",
      "packet": FlutterStandardTypedData(bytes: Data([0x45, 0, 0, 20])),
    ])).data()
    var writes = 0
    fixture.coordinator.handleAppMessage(message, writePacket: { _, _ in
      writes += 1
      return true
    }, completion: nil)
    fixture.coordinator.stop {}
    var reply: Data?
    fixture.coordinator.handleAppMessage(message, writePacket: { _, _ in
      XCTFail("A post-stop message must not write packets")
      return false
    }, completion: { reply = $0 })
    XCTAssertEqual(writes, 0)
    fixture.executor.runAll()
    XCTAssertEqual(writes, 1)
    XCTAssertNotNil(dictionary(from: try XCTUnwrap(reply))["error"])
  }

  func testPacketTunnelProviderRuntimeWritesAppPacketsToPacketFlow() throws {
    let runtime = PacketTunnelProviderRuntime()
    try startRuntime(runtime)
    let message = try PacketTunnelProviderMessage.write(VirtualNetworkPacket(arguments: [
      "interfaceId": "zt00000100da4a",
      "networkIdHex": "8056c2e21c000001",
      "packet": FlutterStandardTypedData(bytes: Data([0x45, 0, 0, 20])),
    ])).data()
    var writes: [(Data, NSNumber)] = []

    let result = runtime.handleAppMessage(message) { packet, protocolFamily in
      writes.append((packet, protocolFamily))
      return true
    }

    guard case .success = result else {
      return XCTFail("Expected runtime write success, got \(result)")
    }
    XCTAssertEqual(writes.count, 1)
    XCTAssertEqual(writes.first?.0, Data([0x45, 0, 0, 20]))
    XCTAssertEqual(writes.first?.1, NSNumber(value: AF_INET))
  }

  func testPacketTunnelProviderRuntimeDrainsPacketFlowReads() throws {
    let runtime = PacketTunnelProviderRuntime()
    try startRuntime(runtime)
    runtime.receivePacketFlowPackets(
      [
        Data([0x45, 0, 0, 20]),
        Data([0x60, 0, 0, 0]),
      ],
      protocols: [
        NSNumber(value: AF_INET),
        NSNumber(value: AF_INET6),
      ]
    )
    let drain = try PacketTunnelProviderMessage.drain(
      interfaceId: "zt00000100da4a",
      networkIdHex: "8056c2e21c000001"
    ).data()

    let result = runtime.handleAppMessage(drain) { _, _ in
      XCTFail("Draining packet-flow reads must not write back to packetFlow")
      return false
    }

    guard case .success(let data?) = result else {
      return XCTFail("Expected drain success, got \(result)")
    }
    let response = dictionary(from: data)
    XCTAssertEqual(response["interfaceId"] as? String, "zt00000100da4a")
    XCTAssertEqual(response["networkIdHex"] as? String, "8056c2e21c000001")
    let packets = response["packets"] as? [[String: Any]]
    XCTAssertEqual(packets?.count, 2)
    XCTAssertEqual(packets?[0]["packet"] as? [Int], [0x45, 0, 0, 20])
    XCTAssertEqual(packets?[0]["protocolFamily"] as? Int, Int(AF_INET))
    XCTAssertEqual(packets?[1]["packet"] as? [Int], [0x60, 0, 0, 0])
    XCTAssertEqual(packets?[1]["protocolFamily"] as? Int, Int(AF_INET6))

    let drainedAgain = runtime.handleAppMessage(drain) { _, _ in
      XCTFail("Draining packet-flow reads must not write back to packetFlow")
      return false
    }
    guard case .success(let emptyData?) = drainedAgain else {
      return XCTFail("Expected second drain success, got \(drainedAgain)")
    }
    let emptyResponse = dictionary(from: emptyData)
    XCTAssertEqual((emptyResponse["packets"] as? [[String: Any]])?.count, 0)
  }

  @MainActor
  func testTunnelTimeoutCancelsOnlyAnUnfinishedStart() {
    var completions = 0
    var cancellations = 0
    var cleanups = 0
    let error = NSError(domain: "test", code: 1)
    let pending = PacketTunnelStartCompletion(cleanup: { cleanups += 1 }) { result in
      completions += 1
      XCTAssertNotNil(result)
    }
    pending.finish(error, stopping: { cancellations += 1 })
    pending.finish(nil) // Late connected notification must not complete again.
    pending.finish(error, stopping: { cancellations += 1 })
    XCTAssertEqual(completions, 1)
    XCTAssertEqual(cancellations, 1)
    XCTAssertEqual(cleanups, 1)

    let connected = PacketTunnelStartCompletion(cleanup: {}) { result in
      completions += 1
      XCTAssertNil(result)
    }
    connected.finish(nil)
    connected.finish(error, stopping: { cancellations += 1 })
    XCTAssertEqual(completions, 2)
    XCTAssertEqual(cancellations, 1) // A stale timeout cannot stop a live tunnel.
  }

  func testPacketTunnelProviderRuntimeBoundsQueuedPackets() throws {
    let runtime = PacketTunnelProviderRuntime()
    try startRuntime(runtime)
    let count = PacketTunnelProviderRuntime.maxQueuedOutboundPackets + 20
    runtime.receivePacketFlowPackets(
      (0..<count).map { Data([0x45, UInt8($0 % 256), 0, 20]) },
      protocols: Array(repeating: NSNumber(value: AF_INET), count: count)
    )
    let drain = try PacketTunnelProviderMessage.drain(
      interfaceId: "zt00000100da4a", networkIdHex: "8056c2e21c000001"
    ).data()
    guard case .success(let data?) = runtime.handleAppMessage(drain, writePacket: { _, _ in false }) else {
      return XCTFail("Expected bounded queue drain")
    }
    let packets = dictionary(from: data)["packets"] as? [[String: Any]]
    XCTAssertEqual(packets?.count, PacketTunnelProviderRuntime.maxQueuedOutboundPackets)
    XCTAssertEqual(packets?.first?["packet"] as? [Int], [0x45, 20, 0, 20])
  }

  func testPacketTunnelProviderRuntimeSerializesConcurrentEnqueueAndDrain() throws {
    let runtime = PacketTunnelProviderRuntime()
    try startRuntime(runtime)
    let drain = try PacketTunnelProviderMessage.drain(
      interfaceId: "zt00000100da4a", networkIdHex: "8056c2e21c000001"
    ).data()
    let countLock = NSLock()
    var drained = 0
    let collect: () -> Void = {
      guard case .success(let data?) = runtime.handleAppMessage(drain, writePacket: { _, _ in false }) else {
        return XCTFail("Expected concurrent drain success")
      }
      let packets = dictionary(from: data)["packets"] as? [[String: Any]]
      countLock.lock()
      drained += packets?.count ?? 0
      countLock.unlock()
    }
    DispatchQueue.concurrentPerform(iterations: 512) { index in
      if index % 2 == 0 {
        runtime.receivePacketFlowPackets([Data([0x45, 0, 0, 20])], protocols: [NSNumber(value: AF_INET)])
      } else {
        collect()
      }
    }
    collect()
    XCTAssertEqual(drained, 256)
    runtime.stop()
    XCTAssertNil(runtime.activeInterfaceId)
  }

  func testPacketTunnelProviderRuntimeStopClearsPacketFlowReadBuffer() throws {
    let runtime = PacketTunnelProviderRuntime()
    try startRuntime(runtime)
    runtime.receivePacketFlowPackets(
      [Data([0x45, 0, 0, 20])],
      protocols: [NSNumber(value: AF_INET)]
    )

    runtime.stop()
    try startRuntime(runtime)
    let drain = try PacketTunnelProviderMessage.drain(
      interfaceId: "zt00000100da4a",
      networkIdHex: "8056c2e21c000001"
    ).data()
    let result = runtime.handleAppMessage(drain) { _, _ in
      XCTFail("Draining packet-flow reads must not write back to packetFlow")
      return false
    }

    guard case .success(let data?) = result else {
      return XCTFail("Expected drain success, got \(result)")
    }
    let response = dictionary(from: data)
    XCTAssertEqual((response["packets"] as? [[String: Any]])?.count, 0)
  }

  func testPacketTunnelProviderRuntimeRejectsInvalidStateAndPackets() throws {
    let runtime = PacketTunnelProviderRuntime()
    let write = try PacketTunnelProviderMessage.write(VirtualNetworkPacket(arguments: [
      "interfaceId": "zt00000100da4a",
      "networkIdHex": "8056c2e21c000001",
      "packet": FlutterStandardTypedData(bytes: Data([0x45, 0, 0, 20])),
    ])).data()

    let missingStartError = waitForRuntimeStart(
      runtime,
      options: nil,
      applySettings: { _, completion in completion(nil) }
    )
    XCTAssertEqual(
      missingStartError as? PacketTunnelProviderRuntimeError,
      .missingStartMessage
    )

    let inactiveResult = runtime.handleAppMessage(write) { _, _ in true }
    guard case .failure(let inactiveError as PacketTunnelProviderRuntimeError) = inactiveResult else {
      return XCTFail("Expected inactive interface failure, got \(inactiveResult)")
    }
    XCTAssertEqual(inactiveError, .inactiveInterface("zt00000100da4a"))

    try startRuntime(runtime)
    let unsupportedProtocol = try PacketTunnelProviderMessage.write(VirtualNetworkPacket(arguments: [
      "interfaceId": "zt00000100da4a",
      "networkIdHex": "8056c2e21c000001",
      "packet": FlutterStandardTypedData(bytes: Data([0x10, 0, 0, 20])),
    ])).data()
    let unsupportedResult = runtime.handleAppMessage(unsupportedProtocol) { _, _ in true }
    guard case .failure(let unsupportedError as PacketTunnelProviderRuntimeError) = unsupportedResult else {
      return XCTFail("Expected unsupported protocol failure, got \(unsupportedResult)")
    }
    XCTAssertEqual(unsupportedError, .unsupportedPacketProtocol)
  }

}

private func fullRequest(interfaceName: String = "zt00000100da4a") -> VirtualNetworkRequest {
  VirtualNetworkRequest(arguments: [
    "networkIdHex": "8056c2e21c000001",
    "interfaceName": interfaceName,
    "nodeAddress": FlutterStandardTypedData(bytes: Data([0xfa, 0xa9, 0x00, 0xda, 0x4a])),
    "dictData": FlutterStandardTypedData(bytes: Data([1, 2, 3])),
    "mtu": NSNumber(value: 1280),
    "managedAddresses": [
      [
        "family": "ipv4",
        "address": "10.147.20.7",
        "prefixLength": NSNumber(value: 24),
        "bytes": FlutterStandardTypedData(bytes: Data([10, 147, 20, 7])),
      ],
      [
        "family": "ipv6",
        "address": "fd00::7",
        "prefixLength": NSNumber(value: 64),
        "bytes": FlutterStandardTypedData(bytes: Data([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7])),
      ],
    ],
    "routes": [
      [
        "target": [
          "family": "ipv4",
          "address": "10.147.20.0",
          "prefixLength": NSNumber(value: 24),
          "bytes": FlutterStandardTypedData(bytes: Data([10, 147, 20, 0])),
        ],
        "gateway": [
          "family": "ipv4",
          "address": "10.147.20.1",
          "prefixLength": NSNumber(value: 0),
          "bytes": FlutterStandardTypedData(bytes: Data([10, 147, 20, 1])),
        ],
        "flags": NSNumber(value: 3),
      ],
    ],
  ])
}

private func waitForCreate(
  _ adapter: ManyTierVirtualNetworkAdapter,
  request: VirtualNetworkRequest
) -> Result<Any?, Error> {
  let expectation = XCTestExpectation(description: "create virtual network")
  var output: Result<Any?, Error>?
  adapter.createVirtualNetwork(request) { result in
    output = result
    expectation.fulfill()
  }
  XCTWaiter().wait(for: [expectation], timeout: 1)
  return output ?? .failure(TestError.missingCompletion)
}

private func waitForWrite(
  _ adapter: ManyTierVirtualNetworkAdapter,
  packet: VirtualNetworkPacket
) -> Result<Void, Error> {
  let expectation = XCTestExpectation(description: "write virtual packet")
  var output: Result<Void, Error>?
  adapter.writeVirtualPacket(packet) { result in
    output = result
    expectation.fulfill()
  }
  XCTWaiter().wait(for: [expectation], timeout: 1)
  return output ?? .failure(TestError.missingCompletion)
}

private enum TestError: Error {
  case missingCompletion
}

private func startRuntime(_ runtime: PacketTunnelProviderRuntime) throws {
  let message = try PacketTunnelProviderMessage.create(fullRequest()).data()
  let error = waitForRuntimeStart(
    runtime,
    options: ["manytierMessage": message as NSData],
    applySettings: { _, completion in completion(nil) }
  )
  XCTAssertNil(error)
}

private func waitForRuntimeStart(
  _ runtime: PacketTunnelProviderRuntime,
  options: [String: NSObject]?,
  applySettings: @escaping PacketTunnelNetworkSettingsApplier
) -> Error? {
  let expectation = XCTestExpectation(description: "start packet tunnel runtime")
  var output: Error?
  runtime.start(
    options: options,
    applySettings: applySettings
  ) { error in
    output = error
    expectation.fulfill()
  }
  XCTWaiter().wait(for: [expectation], timeout: 1)
  return output
}

private final class ManualProviderExecutor: PacketTunnelProviderExecutor {
  private var work: [() -> Void] = []

  func enqueue(_ item: @escaping () -> Void) { work.append(item) }

  func runNext() {
    guard !work.isEmpty else { return XCTFail("Expected queued provider work") }
    work.removeFirst()()
  }

  func runAll() {
    for _ in 0..<100 where !work.isEmpty { runNext() }
    XCTAssertTrue(work.isEmpty, "Unexpected unbounded provider work")
  }
}

private final class HeldProviderSettings {
  var completions: [(Error?) -> Void] = []

  func apply(_ settings: NEPacketTunnelNetworkSettings, completion: @escaping (Error?) -> Void) {
    completions.append(completion)
  }
}

private final class HeldProviderFlow {
  var completions: [([Data], [NSNumber]) -> Void] = []
  var completeFirstReadSynchronously = false
  private var delivered: Set<Int> = []
  private(set) var pending = 0
  private(set) var maximumPending = 0

  func read(_ completion: @escaping ([Data], [NSNumber]) -> Void) {
    completions.append(completion)
    pending += 1
    maximumPending = max(maximumPending, pending)
    if completeFirstReadSynchronously && completions.count == 1 { deliver(0, packets: []) }
  }

  func deliver(_ index: Int, packets: [Data]) {
    if delivered.insert(index).inserted { pending -= 1 }
    completions[index](packets, Array(repeating: NSNumber(value: AF_INET), count: packets.count))
  }
}

private final class ProviderStartResult {
  var errors: [Error?] = []
}

private final class ProviderCoordinatorFixture {
  let runtime = PacketTunnelProviderRuntime()
  let executor = ManualProviderExecutor()
  let settings = HeldProviderSettings()
  let flow = HeldProviderFlow()
  let coordinator: PacketTunnelProviderCoordinator

  init() {
    coordinator = PacketTunnelProviderCoordinator(runtime: runtime, executor: executor)
  }

  func start(
    interfaceName: String = "zt00000100da4a",
    completion: ((Error?) -> Void)? = nil
  ) throws -> ProviderStartResult {
    let result = ProviderStartResult()
    let message = try PacketTunnelProviderMessage.create(fullRequest(interfaceName: interfaceName)).data()
    coordinator.start(
      options: ["manytierMessage": message as NSData],
      applySettings: settings.apply,
      readPackets: { [weak flow] completion in flow?.read(completion) }
    ) { error in
      result.errors.append(error)
      completion?(error)
    }
    return result
  }

  func drain(interfaceName: String) throws -> [[String: Any]] {
    let message = try PacketTunnelProviderMessage.drain(
      interfaceId: interfaceName, networkIdHex: "8056c2e21c000001"
    ).data()
    var reply: Data?
    coordinator.handleAppMessage(message, writePacket: { _, _ in
      XCTFail("Drain must not write packets")
      return false
    }, completion: { reply = $0 })
    executor.runAll()
    return try XCTUnwrap(dictionary(from: XCTUnwrap(reply))["packets"] as? [[String: Any]])
  }
}

private final class FakePacketTunnelManagerStore: PacketTunnelManagerStore {
  let manager = FakePacketTunnelManager()
  var providerBundleIdentifiers: [String] = []

  func loadManager(
    providerBundleIdentifier: String,
    completion: @escaping (Result<PacketTunnelManager, Error>) -> Void
  ) {
    providerBundleIdentifiers.append(providerBundleIdentifier)
    completion(.success(manager))
  }
}

private final class FakePacketTunnelManager: PacketTunnelManager {
  var startOptions: [String: NSObject]?
  var providerMessages: [Data] = []
  var providerMessageResponses: [Data?] = []
  var holdProviderMessageCompletions = false
  var heldProviderMessageCompletions: [(Result<Data?, Error>) -> Void] = []
  var stopCalls = 0

  func start(
    options: [String: NSObject],
    completion: @escaping (Error?) -> Void
  ) {
    startOptions = options
    completion(nil)
  }

  func sendProviderMessage(
    _ data: Data,
    completion: @escaping (Result<Data?, Error>) -> Void
  ) {
    providerMessages.append(data)
    if holdProviderMessageCompletions {
      heldProviderMessageCompletions.append(completion)
      return
    }
    let response = providerMessageResponses.isEmpty ? nil : providerMessageResponses.removeFirst()
    completion(.success(response))
  }

  func stop() {
    stopCalls += 1
  }

  func startedMessage() -> [String: Any] {
    if let data = startOptions?["manytierMessage"] as? Data {
      return dictionary(from: data)
    }
    if let data = startOptions?["manytierMessage"] as? NSData {
      return dictionary(from: data as Data)
    }
    XCTFail("Expected start options to include manytierMessage")
    return [:]
  }
}

private final class FakePacketTunnelDrainScheduler: PacketTunnelDrainScheduler {
  var intervals: [TimeInterval] = []
  var timers: [FakePacketTunnelDrainTimer] = []

  func scheduleRepeating(
    interval: TimeInterval,
    fire: @escaping () -> Void
  ) -> PacketTunnelDrainTimer {
    intervals.append(interval)
    let timer = FakePacketTunnelDrainTimer(fireCallback: fire)
    timers.append(timer)
    return timer
  }
}

private final class FakePacketTunnelDrainTimer: PacketTunnelDrainTimer {
  init(fireCallback: @escaping () -> Void) {
    self.fireCallback = fireCallback
  }

  private let fireCallback: () -> Void
  var isCancelled = false

  func fire() {
    guard !isCancelled else {
      return
    }
    fireCallback()
  }

  func cancel() {
    isCancelled = true
  }
}

private extension Array where Element == Data {
  func singleDictionary() -> [String: Any] {
    guard count == 1, let data = first else {
      XCTFail("Expected exactly one provider message data")
      return [:]
    }
    return dictionary(from: data)
  }

  func lastDictionary() -> [String: Any] {
    guard let data = last else {
      XCTFail("Expected provider message data")
      return [:]
    }
    return dictionary(from: data)
  }
}

private func dictionary(from data: Data) -> [String: Any] {
  do {
    return try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
  } catch {
    XCTFail("Expected JSON dictionary, got \(error)")
    return [:]
  }
}
