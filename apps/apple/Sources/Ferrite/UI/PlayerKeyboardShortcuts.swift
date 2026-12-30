// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2026 James Ng

import SwiftUI

extension View {
    /// Hides the iOS status bar and home indicator while a player is in full screen.
    @ViewBuilder
    func ferriteHidesSystemBars(_ hidden: Bool) -> some View {
        #if os(iOS)
        self
            .statusBarHidden(hidden)
            .persistentSystemOverlays(hidden ? .hidden : .automatic)
        #else
        self
        #endif
    }

    /// Applies a pointer hover callback on platforms that support pointer hover.
    @ViewBuilder
    func ferriteOnHover(_ perform: @escaping (Bool) -> Void) -> some View {
        #if os(tvOS)
        self
        #else
        self.onHover(perform: perform)
        #endif
    }

    /// Space (play/pause), Left/Right (skip 10s), Up/Down (volume), F (full screen), Esc (exit full screen).
    @ViewBuilder
    func ferritePlayerKeyboardShortcuts(
        isActive: Bool,
        onPlayPause: @escaping () -> Void,
        onSkipBackward: @escaping () -> Void,
        onSkipForward: @escaping () -> Void,
        onVolumeUp: @escaping () -> Void,
        onVolumeDown: @escaping () -> Void,
        onToggleFullscreen: @escaping () -> Void,
        onExitFullscreen: @escaping () -> Void
    ) -> some View {
        #if os(tvOS)
        self
        #else
        self.modifier(
            PlayerKeyboardShortcutsModifier(
                isActive: isActive,
                onPlayPause: onPlayPause,
                onSkipBackward: onSkipBackward,
                onSkipForward: onSkipForward,
                onVolumeUp: onVolumeUp,
                onVolumeDown: onVolumeDown,
                onToggleFullscreen: onToggleFullscreen,
                onExitFullscreen: onExitFullscreen
            )
        )
        #endif
    }
}

#if !os(tvOS)
private struct PlayerKeyboardShortcutsModifier: ViewModifier {
    let isActive: Bool
    let onPlayPause: () -> Void
    let onSkipBackward: () -> Void
    let onSkipForward: () -> Void
    let onVolumeUp: () -> Void
    let onVolumeDown: () -> Void
    let onToggleFullscreen: () -> Void
    let onExitFullscreen: () -> Void

    @FocusState private var isKeyboardFocused: Bool

    private static let handledKeys: Set<KeyEquivalent> = [
        .space,
        .leftArrow,
        .rightArrow,
        .upArrow,
        .downArrow,
        .escape,
        KeyEquivalent("f"),
        KeyEquivalent("F")
    ]

    func body(content: Content) -> some View {
        content
            .focusable(isActive)
            .focused($isKeyboardFocused)
            .focusEffectDisabled()
            .onKeyPress(keys: Self.handledKeys) { press in
                guard isActive else { return .ignored }
                switch press.key {
                case .space:
                    onPlayPause()
                    return .handled
                case .leftArrow:
                    onSkipBackward()
                    return .handled
                case .rightArrow:
                    onSkipForward()
                    return .handled
                case .upArrow:
                    onVolumeUp()
                    return .handled
                case .downArrow:
                    onVolumeDown()
                    return .handled
                case .escape:
                    onExitFullscreen()
                    return .handled
                default:
                    if press.characters.lowercased() == "f" {
                        onToggleFullscreen()
                        return .handled
                    }
                    return .ignored
                }
            }
            .onAppear {
                isKeyboardFocused = isActive
            }
            .onChange(of: isActive) { _, active in
                isKeyboardFocused = active
            }
            .simultaneousGesture(
                TapGesture().onEnded {
                    if isActive {
                        isKeyboardFocused = true
                    }
                }
            )
    }
}
#endif
