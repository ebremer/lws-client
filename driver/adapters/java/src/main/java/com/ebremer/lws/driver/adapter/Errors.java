// SPDX-License-Identifier: MIT
package com.ebremer.lws.driver.adapter;

import com.ebremer.lws.AuthenticationException;
import com.ebremer.lws.HttpStatusException;
import com.ebremer.lws.LwsProtocolException;
import com.ebremer.lws.LwsTransportException;
import com.ebremer.lws.SignatureVerificationException;
import com.fasterxml.jackson.core.JacksonException;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.io.UncheckedIOException;
import java.util.Map;

/**
 * Maps what an operation threw to the protocol's {@code error} object (PROTOCOL.md section 4.2): its
 * {@code kind} and {@code message}, and the {@code status} and {@code problem} of the response that caused it.
 */
final class Errors {
    static final String HTTP = "http";
    static final String AUTHENTICATION = "authentication";
    static final String PROTOCOL = "protocol";
    static final String VERIFICATION = "verification";
    static final String TRANSPORT = "transport";
    static final String INVALID_ARGUMENTS = "invalidArguments";
    static final String UNSUPPORTED = "unsupported";
    static final String INTERNAL = "internal";

    /**
     * Protocol kinds by exception class. A thrown exception takes the kind of its nearest class here, so
     * {@code HttpTimeoutException} is {@code transport} through {@code IOException}, and every HTTP status
     * exception ({@code NotFoundException}, {@code ConflictException}, …) is {@code http}.
     */
    private static final Map<Class<?>, String> KINDS = Map.ofEntries(
            Map.entry(HttpStatusException.class, HTTP),
            Map.entry(AuthenticationException.class, AUTHENTICATION),
            Map.entry(LwsProtocolException.class, PROTOCOL),
            Map.entry(SignatureVerificationException.class, VERIFICATION),
            Map.entry(LwsTransportException.class, TRANSPORT),
            Map.entry(UncheckedIOException.class, TRANSPORT),
            // Jackson's exceptions are IOExceptions, but a JSON failure here is the adapter's own.
            Map.entry(JacksonException.class, INTERNAL),
            Map.entry(IOException.class, TRANSPORT),
            // The library's builders and parsers of caller input reject malformed values this way.
            Map.entry(IllegalArgumentException.class, INVALID_ARGUMENTS));

    private Errors() {}

    /** The error object for {@code e}. */
    static ObjectNode of(Throwable e) {
        if (e instanceof AdapterException a) return error(a.kind(), a.getMessage());
        String kind = kind(e);
        if (e instanceof HttpStatusException h) {
            ObjectNode error = error(kind, h.getMessage());
            error.put("status", h.status());
            h.problem().ifPresent(p -> error.set("problem", p.raw()));
            return error;
        }
        if (kind.equals(TRANSPORT)) return error(kind, transportMessage(e));
        if (kind.equals(INTERNAL)) return internal(e);
        return error(kind, String.valueOf(e.getMessage()));
    }

    /** An {@code internal} error: a bug in the adapter or the library. The stack trace goes to the log too. */
    static ObjectNode internal(Throwable e) {
        StringWriter trace = new StringWriter();
        e.printStackTrace(new PrintWriter(trace));
        System.err.print(trace);
        return error(INTERNAL, trace.toString());
    }

    static ObjectNode error(String kind, String message) {
        ObjectNode error = Results.object();
        error.put("kind", kind);
        error.put("message", message);
        return error;
    }

    private static String kind(Throwable e) {
        for (Class<?> c = e.getClass(); c != null; c = c.getSuperclass()) {
            String kind = KINDS.get(c);
            if (kind != null) return kind;
        }
        return INTERNAL;
    }

    /** The message, plus the cause when the message does not already say what it was. */
    private static String transportMessage(Throwable e) {
        String message = String.valueOf(e.getMessage());
        Throwable cause = e.getCause();
        if (cause != null && (cause.getMessage() == null || !message.contains(cause.getMessage()))) {
            message += " (" + cause + ")";
        }
        return message;
    }
}
