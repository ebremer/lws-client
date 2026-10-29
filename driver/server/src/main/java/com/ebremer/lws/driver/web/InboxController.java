// SPDX-License-Identifier: MIT
package com.ebremer.lws.driver.web;

import com.ebremer.lws.driver.clients.ClientRegistry;
import com.ebremer.lws.driver.clients.Inbox;
import jakarta.servlet.http.HttpServletRequest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * The clients' webhook inboxes. A delivery is verified with the client's own library, through its adapter's
 * {@code verify_notification}, and the answer is the client's verdict (driver/PROTOCOL.md section 5.2): {@code 202}
 * when it verified the delivery, {@code 401} when it did not (a {@code verification} error, or any other error its
 * adapter reports). {@code 503} is the driver's own failure: the client's verifier would not start or stopped
 * answering. A delivery to an inbox that does not exist, or with the wrong key, is answered {@code 404}.
 */
@RestController
public class InboxController {

    private final ClientRegistry clients;

    public InboxController(ClientRegistry clients) {
        this.clients = clients;
    }

    @PostMapping("/inbox/{client}/{key}")
    public ResponseEntity<Void> deliver(@PathVariable String client, @PathVariable String key, HttpServletRequest request,
            @RequestBody(required = false) byte[] body) {
        Map<String, List<String>> headers = new LinkedHashMap<>();
        for (String name : Collections.list(request.getHeaderNames())) {
            headers.computeIfAbsent(name.toLowerCase(Locale.ROOT), n -> new ArrayList<>())
                    .addAll(Collections.list(request.getHeaders(name)));
        }
        Inbox.Delivery delivery = clients.deliver(client, key, request.getMethod(), headers, body == null ? new byte[0] : body);
        if (delivery == null) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.status(delivery.answer()).build();
    }
}
