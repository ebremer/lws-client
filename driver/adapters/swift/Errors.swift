// SPDX-License-Identifier: MIT
import Foundation
import LWS

/// Maps what an operation threw to the protocol's `error` object (PROTOCOL.md section 4.2).
enum Errors {
    static let invalidArguments = "invalidArguments"
    static let unsupported = "unsupported"
    static let internalError = "internal"
    static let transport = "transport"

    /// The error object for `error`.
    static func of(_ error: any Error) -> JSONValue {
        if let a = error as? AdapterError { return make(a.kind, a.message) }
        guard let e = error as? LWSError else { return internalError(error) }
        // Every HTTP status, with a case of its own (.notFound, …) or not, is `http`.
        if let h = e.httpError {
            var o = object("http", e.description)
            o["status"] = .int(Int64(h.status))
            // RFC 9457 members are flat: the document as received.
            if let problem = h.problem { o["problem"] = .object(problem.raw) }
            return .object(o)
        }
        switch e {
        case .authentication(let a):
            var o = object("authentication", e.description)
            if let status = a.status { o["status"] = .int(Int64(status)) }
            return .object(o)
        case .transport(let t):
            var message = t.message
            if let cause = t.underlying, !message.contains(String(describing: cause)) { message += " (\(cause))" }
            return make(transport, message)
        case .protocolError(let m):
            return make("protocol", m)
        case .signatureVerification(let m):
            return make("verification", m)
        case .invalidArgument(let m):
            // The library's builders and parsers of caller input reject malformed values with this.
            return make(invalidArguments, m)
        default:
            return internalError(error)
        }
    }

    /// An `internal` error: a bug in the adapter or the library. The description goes to the log too.
    static func internalError(_ error: any Error) -> JSONValue {
        let text = "\(type(of: error)): \(error)"
        FileHandle.standardError.write(Data((text + "\n").utf8))
        return make(internalError, text)
    }

    static func make(_ kind: String, _ message: String) -> JSONValue {
        .object(object(kind, message))
    }

    private static func object(_ kind: String, _ message: String) -> JSONObject {
        ["kind": .string(kind), "message": .string(message)]
    }
}
