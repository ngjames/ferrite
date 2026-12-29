// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2026 James Ng

import Foundation
import SwiftUI

public enum FerritePlatform {
    public static var osLabel: String {
        #if os(macOS)
        return "macOS"
        #elseif os(tvOS)
        return "tvOS"
        #elseif os(iOS)
        return "iOS"
        #else
        return "Apple"
        #endif
    }

    public static var defaultUserAgent: String {
        "Ferrite/0.3 (\(osLabel))"
    }
}

/// HTTP authentication and readable stream error helpers shared by all Apple targets.
public enum FerriteHTTPAuth {
    /// Returns a Basic `Authorization` value when the URL has `user:pass@` credentials.
    public static func authorizationHeader(for url: URL) -> String? {
        guard let rawUser = url.user, !rawUser.isEmpty else { return nil }
        let user = rawUser.removingPercentEncoding ?? rawUser
        let rawPass = url.password ?? ""
        let pass = rawPass.removingPercentEncoding ?? rawPass
        let token = Data("\(user):\(pass)".utf8).base64EncodedString()
        return "Basic \(token)"
    }

    /// Returns the URL without `user:pass@` so AVFoundation does not open a login prompt.
    public static func urlWithoutUserInfo(_ url: URL) -> URL {
        guard url.user != nil || url.password != nil,
              var comps = URLComponents(url: url, resolvingAgainstBaseURL: false)
        else { return url }
        comps.user = nil
        comps.password = nil
        return comps.url ?? url
    }

    public static func credential(for url: URL) -> URLCredential? {
        guard let rawUser = url.user, !rawUser.isEmpty else { return nil }
        let user = rawUser.removingPercentEncoding ?? rawUser
        let rawPass = url.password ?? ""
        let pass = rawPass.removingPercentEncoding ?? rawPass
        return URLCredential(user: user, password: pass, persistence: .forSession)
    }

    /// Answers HTTP Basic/Digest challenges with credentials embedded in the request URL.
    public static func handleChallenge(
        for task: URLSessionTask,
        challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        let method = challenge.protectionSpace.authenticationMethod
        if challenge.previousFailureCount == 0,
           method == NSURLAuthenticationMethodHTTPBasic || method == NSURLAuthenticationMethodHTTPDigest,
           let url = task.originalRequest?.url ?? task.currentRequest?.url,
           let cred = credential(for: url) {
            completionHandler(.useCredential, cred)
        } else {
            completionHandler(.performDefaultHandling, nil)
        }
    }

    /// Turns URLSession and AVFoundation errors into short, clear messages.
    public static func userFacingMessage(for error: Error) -> String {
        let ns = error as NSError
        guard ns.domain == NSURLErrorDomain else { return error.localizedDescription }
        switch ns.code {
        case NSURLErrorUserAuthenticationRequired:
            return "The stream server requires a login (HTTP 401). Check the username and password in the stream URL, or that your subscription is active."
        case NSURLErrorNotConnectedToInternet:
            return "No internet connection. Check your network and try again."
        case NSURLErrorCannotFindHost, NSURLErrorDNSLookupFailed:
            return "Cannot find the stream server. Check the stream URL."
        case NSURLErrorCannotConnectToHost:
            return "Cannot connect to the stream server. Check the stream URL and port."
        case NSURLErrorTimedOut:
            return "The stream server did not answer in time. Try again."
        case NSURLErrorNetworkConnectionLost:
            return "The network connection was lost. Try again."
        case NSURLErrorSecureConnectionFailed,
             NSURLErrorServerCertificateHasBadDate,
             NSURLErrorServerCertificateUntrusted,
             NSURLErrorServerCertificateHasUnknownRoot,
             NSURLErrorServerCertificateNotYetValid:
            return "The stream server has a security certificate problem."
        case NSURLErrorAppTransportSecurityRequiresSecureConnection:
            return "The system blocked this insecure HTTP connection. Use HTTPS or turn on HTTP access."
        default:
            return error.localizedDescription
        }
    }

    /// Turns a non-2xx HTTP status into a short, clear message.
    public static func httpStatusMessage(_ statusCode: Int) -> String {
        switch statusCode {
        case 401:
            return "The stream server requires a login (HTTP 401). Check the username and password in the stream URL, or that your subscription is active."
        case 403:
            return "The stream server refused access (HTTP 403). Check your account, or that you did not reach the connection limit."
        case 404:
            return "The stream was not found on the server (HTTP 404). Check the stream URL."
        case 407:
            return "The proxy server requires a login (HTTP 407). Check the proxy username and password in Preferences."
        case 429:
            return "The stream server is busy (HTTP 429). Try again later."
        default:
            return "The stream server returned HTTP \(statusCode)."
        }
    }
}

public extension View {
    @ViewBuilder
    func ferriteRoundedTextField() -> some View {
        #if os(tvOS)
        self
        #else
        self.textFieldStyle(.roundedBorder)
        #endif
    }

    @ViewBuilder
    func ferriteBorderlessButton() -> some View {
        #if os(tvOS)
        self.buttonStyle(.plain)
        #else
        self.buttonStyle(.borderless)
        #endif
    }

    @ViewBuilder
    func ferriteCompactMenu() -> some View {
        #if os(macOS)
        self.menuStyle(.borderlessButton)
        #else
        self
        #endif
    }

    @ViewBuilder
    func ferriteSmallControl() -> some View {
        #if os(tvOS)
        self
        #else
        self.controlSize(.small)
        #endif
    }

    @ViewBuilder
    func ferriteMiniControl() -> some View {
        #if os(tvOS)
        self
        #else
        self.controlSize(.mini)
        #endif
    }

    @ViewBuilder
    func ferriteBarBackground() -> some View {
        #if os(tvOS)
        self.background(.thinMaterial)
        #else
        self.background(.ultraThinMaterial)
        #endif
    }
}
