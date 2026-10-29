# lws-client driver

An [MCP](https://modelcontextprotocol.io/) server that controls all ten lws-client libraries, and the Rust one
as a WebAssembly component too, so that a test service or an agent can make each client do exactly what a test
needs. It starts a client in the language under test, tells it what to do, and reports what the client did.

The server is a Spring Boot 4.1 application built on **Spring AI 2.0.1** (its MCP server, Streamable HTTP
or stdio). Behind it, each language has an **adapter**: a small program, written in that language with that
language's lws-client, that runs operations it is sent on stdin and reports what happened on stdout. The
adapters speak [Touchstone](https://github.com/ebremer/touchstone)'s client driver protocol,
`touchstone-driver/1`, of which [PROTOCOL.md](PROTOCOL.md) is a copy. So Touchstone drives them itself as well:
its client sessions record and judge every request a client sends, and with an adapter nobody has to run the
client by hand (see [Testing against Touchstone](#testing-against-touchstone)).

```
 An MCP client (an agent, a test service)
        │  MCP: start_client, read, create, patch_linkset, subscribe, …
        ▼
 ┌─────────────────────────────┐   touchstone-driver/1 (JSON lines on stdin/stdout)   ┌───────────────────┐
 │ lws-client-driver           │ ───────────────────────────────────────────────────▶ │ adapter (Go)      │──▶ lws-client-go ──▶ storage
 │ Spring AI MCP server        │ ───────────────────────────────────────────────────▶ │ adapter (Python)  │──▶ lws_client    ──▶ storage
 │ + webhook inboxes           │                          …                           │ …                 │
 └─────────────────────────────┘                                                      └───────────────────┘
```

Every adapter is a thin, faithful wrapper: it calls the library's own operation with the library's own
options and reports the library's own result or error. Nothing is retried or smoothed over, because the
point is to see what the **client** sends.

## Layout

| Path | What |
|---|---|
| [`PROTOCOL.md`](PROTOCOL.md) | the adapter protocol, `touchstone-driver/1`: a copy of [Touchstone's](https://github.com/ebremer/touchstone/blob/master/driver/PROTOCOL.md), which is the authoritative one |
| [`protocol.schema.json`](protocol.schema.json) | its JSON Schema, also Touchstone's |
| [`server/`](server) | the MCP server (Maven, Spring Boot 4.1.1, Spring AI 2.0.1, Java 17) |
| [`adapters/<language>/`](adapters) | one adapter per language: `java`, `js`, `python`, `go`, `rust`, `cpp`, `csharp`, `swift`, `php`, `kotlin`, and `wasm` for the component |
| [`adapters/check.mjs`](adapters/check.mjs) | checks an adapter against the mock server, through the protocol |
| [`pom.xml`](pom.xml) | builds the Java library, the Java adapter and the server together |

## Build

Build each language's library first, as its own README says. Then the adapters, from the repository
root:

| Adapter | Build | Command the driver runs (from `driver/`) |
|---|---|---|
| Java | `mvn -f driver/pom.xml package` (also builds the server) | `java -jar adapters/java/target/lws-driver-adapter-java.jar` |
| JavaScript | `cd js && npm ci && npm run build` (the adapter imports `js/dist`) | `node adapters/js/adapter.mjs` (Node 20+) |
| Python | `pip install -e "python[crypto]"` into the Python that runs it | `python3 adapters/python/adapter.py` |
| Go | `cd driver/adapters/go && go build -o bin/lws-driver-adapter-go .` | `adapters/go/bin/lws-driver-adapter-go` |
| Rust | `cargo build --release --manifest-path driver/adapters/rust/Cargo.toml` | `adapters/rust/target/release/lws-driver-adapter-rust` |
| C++ | `cmake -S driver/adapters/cpp -B driver/adapters/cpp/build -G Ninja && cmake --build driver/adapters/cpp/build` | `adapters/cpp/build/lws-driver-adapter-cpp` |
| C# | `dotnet publish driver/adapters/csharp -c Release -r linux-x64 --self-contained -p:PublishSingleFile=true -o driver/adapters/csharp/bin` (.NET 10 SDK) | `adapters/csharp/bin/lws-driver-adapter-csharp` |
| Swift | `swift build -c release --product lws-driver-adapter-swift` at the repository root (Swift 6.0+); `--static-swift-stdlib --build-system native` makes a binary that needs only the system libcurl | `../.build/release/lws-driver-adapter-swift` |
| PHP | nothing to build: the adapter loads the library from `php/src` (or through `vendor/autoload.php` after `composer install`); PHP 8.2+ with ext-curl, ext-openssl and ext-sodium | `php adapters/php/adapter.php` |
| Kotlin | `kotlin/gradlew -p driver/adapters/kotlin jar` (JDK 17+; the build includes the library in `kotlin/`) | `java -jar adapters/kotlin/build/libs/lws-driver-adapter-kotlin.jar` |
| WebAssembly | `cargo build --release --target wasm32-wasip2 --manifest-path wasm/Cargo.toml`, then `cargo build --release --manifest-path driver/adapters/wasm/Cargo.toml` (Rust 1.96+) | `adapters/wasm/target/release/lws-driver-adapter-wasm ../wasm/target/wasm32-wasip2/release/lws_client.wasm` |

Check an adapter with the mock server (Node 22+). The mock server is on plain http, so the adapter needs
`LWS_DRIVER_INSECURE_HTTP=1`, which lets its client use an authorization server there:

```sh
LWS_DRIVER_INSECURE_HTTP=1 node driver/adapters/check.mjs -- driver/adapters/go/bin/lws-driver-adapter-go
# ...
# touchstone-driver/1 adapter lws-client (Go): … passed, 0 failed, 0 skipped
```

Touchstone's own checker says whether an adapter keeps the protocol. It needs no storage:
`touchstone driver check -- <the adapter's command>`.

## Run

```sh
cd driver
java -jar server/target/lws-client-driver.jar
# MCP (Streamable HTTP) at http://127.0.0.1:18095/mcp
```

The commands above are the defaults, in [`application.yaml`](server/src/main/resources/application.yaml).
Override any of them, for example to use a virtual environment's Python:

```sh
java -jar server/target/lws-client-driver.jar \
    --lws.driver.languages.python.command=/opt/venv/bin/python,adapters/python/adapter.py
```

`list_languages` says which adapters are built and ready; with `probe` it starts each once and reports its
hello: the client's name and version, its kinds of authentication, and the operations it lacks.

For an MCP client that starts the driver itself, there is a stdio mode. It has no HTTP server, so no
inboxes:

```sh
java -jar server/target/lws-client-driver.jar --spring.profiles.active=stdio
```

### Settings

| Setting | Default | Meaning |
|---|---|---|
| `server.address`, `server.port` | `127.0.0.1`, `18095` | where the MCP endpoint and the inboxes listen |
| `lws.driver.token` | none | the bearer token the MCP endpoint requires. **Required** unless `server.address` is loopback: the server refuses to start otherwise |
| `lws.driver.allowed-targets` | any | URL prefixes the clients may be pointed at, such as a Touchstone service's base |
| `lws.driver.allowed-origins` | none | browser origins allowed to call `/mcp`; a request with any other `Origin` is refused (DNS rebinding) |
| `lws.driver.public-base-url` | `http://<server.address>:<port>` | the driver's URL as a storage reaches it, for inbox URLs |
| `lws.driver.home` | `.` | the driver directory; relative adapter commands resolve against it |
| `lws.driver.operation-timeout` | `60s` | an adapter that takes longer is stopped |
| `lws.driver.max-clients`, `lws.driver.idle-timeout` | `16`, `2h` | how many clients may run, and when an unused one is stopped |
| `lws.driver.insecure-http` | `false` | `true` lets the clients use an authorization server on plain http (testing only, such as a local Touchstone session): every adapter the driver starts gets `LWS_DRIVER_INSECURE_HTTP=1` in its environment. `LWS_DRIVER_INSECURE_HTTP=1` in the driver's own environment sets it too. Otherwise no adapter gets that variable, unless its language's `environment` sets it |

Whoever can call the MCP endpoint can make the clients send requests with the credentials they were
given. Keep it on loopback, or behind the token and the target allow-list.

## The tools

**The driver's own:**

| Tool | |
|---|---|
| `list_languages` | the languages, whether each adapter is ready, and (with `probe`) the client's name and version, its kinds of authentication and the operations it lacks |
| `start_client` | starts a client: a language and one identity (`none`; `bearer` with a token; `cid` with an agent and a private JWK; `openid` with an ID Token; `saml` with an assertion, where the client has SAML credentials). Returns its id, the client's name and version, and the agent it acts as |
| `list_clients`, `stop_client`, `client_log` | the running clients, stopping one, its adapter's stderr |
| `open_inbox`, `inbox_deliveries` | a webhook inbox on the driver's HTTP server, and what was delivered to it |

**One per LWS operation**, each taking `client` and the operation's arguments of PROTOCOL.md §5, 28 in all:
`discover_storage`, `head`, `read`, `list_container`, `create`, `create_container`, `update`, `patch`, `delete`,
`read_linkset`, `update_linkset`, `patch_linkset`, `move`, `request_access`, `get_access_request`,
`list_access_requests`, `cancel_access_request`, `grant_access`, `get_access_grant`, `list_access_grants`,
`revoke_access_grant`, `subscribe`, `list_subscriptions`, `get_subscription`, `unsubscribe`,
`verify_notification`, `list_types`, `search`.

An operation tool returns the adapter's response as structured content (and as JSON text):
`{"ok": true, "result": …}`, or `{"ok": false, "error": {"kind": "http", "status": 409, …}}`. An error outcome
is something the client did, which a test may well be looking for. Its `kind` is one of the protocol's
(PROTOCOL.md §4.2): `http` (with the response's `status`), `authentication`, `protocol`, `verification`,
`transport`, `invalidArguments`, `unsupported` or `internal`. `unsupported` means that language's client lacks
the operation, or an argument it was given. A **tool error** (`isError`) means the driver itself could not do
it: an unknown client, an adapter that will not start or stopped answering, a target outside the allowed ones.

### Inboxes

`open_inbox` gives a client an inbox at `<public-base-url>/inbox/<client>/<secret>`, and `subscribe` uses
it when no inbox is given. A delivery to it is verified with the client's own `WebhookVerifier`, in a
second adapter process so that a delivery never waits for the client. It is answered `202` when the client
verifies it and `401` when it does not (its adapter answers `verification`, or any other error). `503` means
the driver could not ask: the verifier would not start or stopped answering. That delivery's outcome has the
kind `DriverError`, which is the driver's own, not one of the protocol's. `inbox_deliveries` returns each
delivery, its verdict and the inbox's answer. The storage must be able to reach the inbox: a local Touchstone
needs `--allow-private-inboxes`, and a public one needs the driver behind a public https URL.

## Testing against Touchstone

The adapters speak Touchstone's own protocol, so Touchstone drives them itself, without this server. It starts
the adapter and a client session, and walks the client through every client rule, starting each task and
arming each fault on the way. The session judges the client's requests exactly as when a person drives it.
See [Let Touchstone drive your client](https://github.com/ebremer/touchstone/blob/master/docs/testing-a-client.md#let-touchstone-drive-your-client)
and Touchstone's [harness-driver README](https://github.com/ebremer/touchstone/blob/master/harness-driver/README.md).

Register each adapter in Touchstone's `adapters.yaml`, with the client-session service to use. For the Go
adapter, with this repository next to the touchstone one:

```yaml
services:
  local: http://localhost:18090/touchstone/clients
clients:
  lws-client-go:
    command: [adapters/go/bin/lws-driver-adapter-go]
    directory: ../lws-client/driver                # relative to adapters.yaml
    environment: {LWS_DRIVER_INSECURE_HTTP: "1"}   # a local session is on plain http
```

The other adapters register the same way, with their commands from the table under [Build](#build). Then, in
the touchstone repository:

```sh
# Touchstone's client-session service, locally:
java -jar harness-clients/target/touchstone-clients.jar --port 18090 \
    --definitions definitions --catalog catalog --allow-private-inboxes
# Drive the Go client through a session:
touchstone drive --client lws-client-go --out results/go
```

It writes `results.json` (each rule with a note on how its drive went), `earl.ttl` and `junit.xml`, and exits
`1` when a MUST rule failed. The reports' subject is the client the adapter's hello names, such as
`lws-client (Go)`. A public service is on https, so it needs no `LWS_DRIVER_INSECURE_HTTP`, but its webhook
rules need the inbox Touchstone hosts at a public https URL (`--inbox-public-base`).

## Adding an operation

The protocol is Touchstone's, so an operation is added there first: PROTOCOL.md §8 says what
`touchstone-driver/1` may gain. Then follow [CONTRIBUTING.md](../CONTRIBUTING.md), and:
- copy the new PROTOCOL.md and protocol.schema.json here, and add the operation to the tool catalog,
  [`operations.json`](server/src/main/resources/operations.json);
- implement it in all ten adapters (for `wasm`, in the component's interface, wasm/wit/lws.wit, first);
- add a check to `adapters/check.mjs`.

`OperationCatalogTest` fails until the catalog and PROTOCOL.md agree.
