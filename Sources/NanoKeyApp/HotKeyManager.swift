import Carbon.HIToolbox

/// One system-wide key combination. Unlike an event monitor, this needs no Accessibility or Input Monitoring permission.
@MainActor
final class HotKeyManager {
    enum State: Equatable {
        case off, active
        /// Another app holds the combination exclusively.
        case conflict
        case failed(OSStatus)
    }

    var onPress: () -> Void = {}
    private(set) var state = State.off
    private static let id = EventHotKeyID(signature: 0x4E4B_4559, id: 1)  // "NKEY"
    private let keyCode: Int
    private let modifiers: Int
    private var hotKey: EventHotKeyRef?
    private var handler: EventHandlerRef?

    /// ⌥⌘K unless told otherwise.
    init(keyCode: Int = kVK_ANSI_K, modifiers: Int = optionKey | cmdKey) {
        self.keyCode = keyCode
        self.modifiers = modifiers
    }

    /// Does nothing when already in the wanted state; after a failure, enabling tries again.
    func setEnabled(_ enabled: Bool) {
        if enabled {
            if state != .active { register() }
        } else {
            unregister()
            state = .off
        }
    }

    /// Leaves the event to other handlers unless it is about this combination.
    func handle(_ event: EventRef) -> OSStatus {
        var id = EventHotKeyID()
        let status = GetEventParameter(
            event, EventParamName(kEventParamDirectObject), EventParamType(typeEventHotKeyID), nil,
            MemoryLayout<EventHotKeyID>.size, nil, &id
        )
        guard status == noErr, id.signature == Self.id.signature, id.id == Self.id.id else { return OSStatus(eventNotHandledErr) }
        onPress()
        return noErr
    }

    private func register() {
        var pressed = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
        // Retained until `unregister()`, so the callback can never see a freed object.
        let context = Unmanaged.passRetained(self)
        var status = InstallEventHandler(GetApplicationEventTarget(), { _, event, context in
            guard let event, let context else { return OSStatus(eventNotHandledErr) }
            let manager = Unmanaged<HotKeyManager>.fromOpaque(context).takeUnretainedValue()
            // Carbon delivers application events on the main thread.
            return MainActor.assumeIsolated { manager.handle(event) }
        }, 1, &pressed, context.toOpaque(), &handler)
        guard status == noErr else {
            context.release()
            handler = nil
            state = .failed(status)
            return
        }
        // Conflicts are reported only between apps that both ask for exclusive use.
        status = RegisterEventHotKey(
            UInt32(keyCode), UInt32(modifiers), Self.id, GetApplicationEventTarget(), OptionBits(kEventHotKeyExclusive), &hotKey
        )
        guard status == noErr else {
            hotKey = nil
            unregister()
            state = status == OSStatus(eventHotKeyExistsErr) ? .conflict : .failed(status)
            return
        }
        state = .active
    }

    private func unregister() {
        if let hotKey { UnregisterEventHotKey(hotKey) }
        hotKey = nil
        guard let handler else { return }
        RemoveEventHandler(handler)
        self.handler = nil
        Unmanaged.passUnretained(self).release()
    }
}
