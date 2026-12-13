# Transports

This page explains why masque speaks MASQUE over HTTP/3, HTTP/2 and HTTP/1.1, what genuinely differs between the three, and exactly what masque relies on from the `quic` (`quic_h3`), `h2` and `h1` libraries. Read it before you change transport-specific code, and always before you bump one of those dependencies. After reading it you will know which differences are real protocol differences (and must stay) and which calls and messages form the contract with each library. Server and client flows are covered in [server internals](server-internals.md) and [client internals](client-internals.md).

## Why three transports

HTTP/3 is the native MASQUE transport: HTTP datagrams ride QUIC DATAGRAM frames, so UDP and IP packets stay unreliable and unordered. Some networks block UDP, so HTTP/2 over TLS/TCP is the fallback. Some paths also strip ALPN or refuse HTTP/2, so HTTP/1.1 is a last resort. The client races them (h3 first, h2 after a head start, h1 last) as described in [client internals](client-internals.md#the-racer). A proxy that wants every client to get through starts one listener per transport.

## What genuinely differs

### Datagrams vs DATAGRAM capsules

| | h3 | h2 | h1 |
|---|---|---|---|
| Packet carriage | QUIC DATAGRAM frame; `quic_h3` adds and strips the quarter stream id | DATAGRAM capsule (type 0) on the stream body | DATAGRAM capsule on the upgraded TLS socket |
| Inner payload | context id varint + payload (`masque_datagram`) | same | same |
| Reliability | unreliable, may be dropped | reliable, ordered | reliable, ordered |
| Size limit | `quic_h3:max_datagram_size/2`, which since quic 3.0 is what fits the confirmed path MTU now (it grows as path MTU discovery confirms larger packets) and `{error, closed}` once the connection is gone; the server drops larger payloads, the client returns `{error, {datagram_too_large, _, _}}` | only the UDP 65 527 byte cap (RFC 9298) | same as h2 |
| Capsule codec | `masque_capsule` (wraps `quic_h3_capsule`) | `h2_capsule` | `h1_capsule` |

Control capsules (CONNECT-IP address and route capsules, udp-bind compression capsules) travel on the stream body on all three. CONNECT-TCP uses no capsules at all: the body is the byte stream.

### Router only on h3

`quic_h3` delivers HTTP datagrams to the connection's owner pid, not to the process that claimed the stream. So on h3 one process per connection must receive all datagrams and route them by stream id: the router, `masque_server_connection`. `h2` and `h1` deliver everything a tunnel needs to the stream's handler (h2) or the socket owner (h1), so sessions there need no router. The same reason puts `masque_upstream_owner` in the middle of pooled h3 client streams (see [pool](pool.md)).

### GOAWAY

HTTP/3 GOAWAY carries the first stream id the sender will not process; HTTP/2 GOAWAY carries the last stream id it did process. Client sessions follow that: on h3 a stream id at or above the GOAWAY id ends with `goaway`; on h2 a stream id above the last-stream-id does; lower ids keep running. On the server side masque neither sends GOAWAY (draining only rejects new requests) nor reacts to one: the h3 router ignores it and on h2 it reaches the handler's `handle_info/2`.

### HTTP/1.1: Upgrade vs classic CONNECT

```mermaid
sequenceDiagram
  participant C as client session
  participant L as h1 listener
  participant S as server session
  alt CONNECT-UDP, CONNECT-IP, udp-bind (Upgrade)
    C->>L: GET path, Connection Upgrade, Upgrade connect-udp, Capsule-Protocol ?1
    L->>S: start session (validate, accept/1 passed)
    S->>S: handler init/2
    S->>C: 101 Switching Protocols, via h1:accept_upgrade/3
    Note over C,S: TLS socket now carries capsules
  else CONNECT-TCP (classic CONNECT)
    C->>L: CONNECT host:port HTTP/1.1, Host host:port
    L->>S: start session
    S->>S: handler init/2
    S->>C: 200, via h1:accept_connect/3
    Note over C,S: TLS socket now carries raw bytes
  end
```

- **Two request shapes.** Upgrade (`GET`, RFC 9298 section 3.2) for the capsule protocols; classic `CONNECT` (RFC 9110 section 9.3.6) for TCP. There is no Extended CONNECT on HTTP/1.1, so `tcp_uri_template` does not apply to the h1 listener. The classic CONNECT client (`masque_tcp_h1_client_session`) bypasses the `h1` library and writes the request itself over `ssl:connect/4`, optionally with `Proxy-Authorization`.
- **Close on reject.** A rejected Upgrade or CONNECT gets `connection: close` and the connection is closed (RFC 9931), so later bytes cannot be taken as part of the rejected request.
- **One tunnel per connection.** After 101 or 200 the socket belongs to the tunnel, so there is no tunnel counting and no pooling on h1.
- **No half-close.** OTP `ssl` drops the connection when it receives the peer's `close_notify`, so a TLS tunnel cannot half-close. On h1 a CONNECT-TCP FIN in either direction ends the tunnel.
- **Idle timer.** Every server session has one (`idle_timeout_ms`, see [server internals](server-internals.md#h1-path)).

### Tunnel counting

| Transport | Where | Counted |
|---|---|---|
| h3 | router state | live sessions plus pending ones, checked in `start_session` |
| h2 | ETS table `masque_h2_tunnel_counts` (created by `masque_sup`), keyed by h2 connection pid | reserved after `accept/1`, released by the session's `terminate/2` or when the session fails to start |
| h1 | none | one tunnel per connection by construction |

## Dependency contracts

These are the calls and messages masque depends on. The versions pinned in `rebar.config` today are `quic` 3.4.0, `h2` 0.18.3, `h1` (`erlang_h1`) 0.13.1 and `instrument` 2.0.0.

### quic_h3 (package `quic`)

Server calls: `quic_h3:start_server/3` (`cert`, `key`, `settings`, `quic_opts`, `handler`, `connection_handler`), `stop_server/1`, `send_response/4`, `send_data/4`, `send_datagram/3`, `max_datagram_size/2`, `cancel/3`, `set_stream_handler/4`, `get_quic_conn/1`, and `quic:peername/1`, `quic:peercert/1`.

Client calls: `quic_h3:connect/3` with `sync => true`, `connect_timeout`, `settings`, `h3_datagram_enabled => true`, `quic_opts`; `get_peer_settings/1`; `request/3` with `end_stream => false` (and `flow_control => manual` for CONNECT-TCP, whose credit goes back with `consume/3` as the owner reads); `send_data/4`, `send_datagram/3`, `cancel/2,3`, `close/1`, `unset_stream_handler/2` (pool). A later `set_stream_handler/4` without `flow_control` keeps the stream's mode.

Assumptions:

- `quic_h3:connect/3` returns `{error, Reason}` with the reason the server closed with when it closes right after the handshake, for example `{peer_closed, transport, 16#174, _, _}` (TLS alert certificate_required) from a listener that requires client certificates (quic 3.3.0; it used to crash the caller or wait for `connect_timeout`).
- `connection_handler` is `fun(ConnPid) -> map()`; it runs inside the quic listener process and its `owner`, `handler` and `h3_datagram_enabled` keys override the listener defaults for that connection.
- The dispatch `handler` fun is called in a freshly spawned process per request.
- Since quic 3.4.0 that process is stopped, with exit reason `{shutdown, Event}`, when the client resets the stream, sends STOP_SENDING or closes the connection, unless a process registered for the stream with `set_stream_handler`. Every masque server session registers from its own process, so a live tunnel is not affected; a request cancelled while it is dispatched just ends its dispatch process.
- Since quic 3.4.0 datagrams for a stream whose peer has ended its side are dropped by `quic_h3` (RFC 9297 section 2.1), and a server's GOAWAY names the stream after the last request it accepted, resetting later ones with H3_REQUEST_REJECTED.
- `settings` must carry `enable_connect_protocol => 1` and `h3_datagram => 1` (`merged_settings/1` in `masque_server`).
- In server role, body bytes of a stream nobody claimed are buffered by `quic_h3` (bounded by `max_buffered_body`; overflow resets that stream with `H3_EXCESSIVE_LOAD`). `set_stream_handler/4` with `drain_buffer => false` replays them to the new handler as messages. The default, `drain_buffer => true`, returns them in the reply instead.
- `send_data/4` returns `{error, send_queue_full}` when the stream's queue is full.
- `send_response/4` with a 1xx status sends it at once as an interim response, and the final response can follow (CONNECT-TCP `100 Continue`). In client role, interim responses arrive as `{response, Sid, Status, Headers}` with `Status` below 200, followed by the final one.
- `quic:migrate/1` returns `{error, handshake_not_confirmed}` until the handshake is confirmed, and `{error, no_available_connection_id}` until the peer has issued a spare id. Both are temporary; `masque:migrate/1` passes them through.
- With `notify_streams_available => true` (since 2.6.0), a request refused with `{error, stream_limit}` is followed, once a stream can open again, by `{quic_h3, C, {streams_available, bidi}}` to the connection owner. The upstream owner sets it on every dial.
- `{closed, Reason}` carries `{peer_closed, application, Code, Phrase}` when the peer closes with an error code, `normal` otherwise. masque only matches `{closed, _}`.
- A listener refuses a client that offers none of its ALPN protocols, so every masque client offers `h3`.
- `require_client_cert => true` in a listener's `quic_opts` asks for a client certificate, refuses a client without one, and needs `cacerts` or `cacertfile` to start. `quic:peercert/1` then returns the DER leaf (`add_peer_info/2`).
- QUIC closes a connection after 30 s without received packets (`idle_timeout`). Every masque client and listener sets `keep_alive_interval => auto`, so a tunnel lasts until the session idle timer ends it. Only received packets restart the QUIC timer, so a vanished peer still times out.

Messages to the connection owner (router, pooled upstream owner, or client session):

| Message | Used by |
|---|---|
| `{quic_h3, C, {datagram, Sid, Payload}}` | router, upstream owner, client sessions |
| `{quic_h3, C, {stream_reset, Sid, Code}}` (stream not claimed) | router, upstream owner, client sessions |
| `{quic_h3, C, {response, Sid, Status, Headers}}` | client sessions, upstream owner |
| `{quic_h3, C, {data, Sid, Data, Fin}}` (client role, no handler) | client sessions, upstream owner |
| `{quic_h3, C, connected}` | router (starts monitoring the H3 connection) |
| `{quic_h3, C, {closed, Reason}}` | router, upstream owner, client sessions |
| `{quic_h3, C, {goaway, Id}}` | client sessions, upstream owner (broadcasts it) |

Messages to a stream handler (server session after the claim): `{quic_h3, C, {data, Sid, Data, Fin}}`, `{quic_h3, C, {stream_reset, Sid, Code}}`.

Known quirks: `quic_h3:connect_opts()` does not declare `sync` and `h3_datagram_enabled`, so the client sessions carry `-dialyzer({nowarn_function, ...})`.

### h2

Server calls: `h2:start_server/3` (`cert`, `key` as PEM paths, `handler`, `enable_connect_protocol => true`, `settings`, `acceptors`, `ssl_opts`), `stop_server/1`, `peername/1`, `peercert/1`, `send_response/4`, `send_data/4`, `send_data/5` with `#{block => Ms}`, `cancel/3` (`protocol_error`, `connect_error`, `internal_error`), `set_stream_handler/3`.

Client calls: `h2:connect/3` (`transport => ssl`, `ssl_opts`, `sync => true`, `timeout`, `settings`), `get_peer_settings/1`, `get_settings/1` (our `initial_window_size`, which sets the credit step), `request/3` with `#{protocol => ...}` (and `flow_control => manual` for CONNECT-TCP, credit back with `consume/3`), `send_data/4`, `cancel/2`, `close/1`, and `h2_capsule:encode/2`, `decode/1`.

Assumptions:

- The dispatch `handler` fun is called in a spawned process per request.
- `set_stream_handler/3` replays events that arrived before the claim as messages and returns `ok` (`drain_buffer` defaults to `false`, the opposite of `quic_h3`). The h2 udp and ip sessions still also accept the `{ok, Chunks}` reply of `drain_buffer => true`; the tcp and udp-bind sessions ignore any chunks, which is safe only while the default stays `false`.
- On connection teardown and on GOAWAY, `h2` sends the event to every registered stream handler as well as the owner.
- `h2_capsule:decode/1` returns the DATAGRAM type as the atom `datagram`.
- `send_response/4` with 100 sends an interim HEADERS frame and the stream accepts the final response after it; h2 has no separate call for interim responses. In client role they arrive as `{informational, Sid, Status, Headers}`.
- `get_peer_settings/1` exposes `enable_connect_protocol` and `max_concurrent_streams` (which may be `unlimited`).
- A client request past the peer's `max_concurrent_streams` is refused with `{error, max_streams_exceeded}`. With `notify_stream_available => true` (since 0.15.0) the owner then gets `{h2, C, stream_available}` once a request fits again. The upstream owner sets it on every dial.
- The listener owns its listen socket (since 0.14.0): a server started from a process that exits keeps serving, and `stop_server/1` returns once it is stopped.
- `peercert/1` returns the client's DER certificate when the listener asked for one (`ssl_opts => [{verify, verify_peer}, {cacerts, _}]`), `{error, no_peercert}` otherwise.
- A peer that sends more than 20 SETTINGS frames a second, or makes the server reset streams faster than its cap (MadeYouReset), has its connection closed.

Messages to a stream handler or owner: `{h2, C, {data, Sid, Data, Fin}}`, `{h2, C, {stream_reset, Sid, Code}}`, `{h2, C, {response, Sid, Status, Headers}}` (client), `{h2, C, {closed, Reason}}`, `{h2, C, {goaway, LastId, Code}}`.

### h1 (package `erlang_h1`)

Server calls: `h1:start_server/3` (`transport => ssl`, `cert`, `key`, `handler`, `acceptors`, `ssl_opts`, and the pre-upgrade limits `handshake_timeout`, `request_timeout`, `idle_timeout`, header sizes; the listener owns its socket since 0.9.3), `peername/1`, `peercert/1` (0.10.0: the client's DER certificate when the listener asked for one), `stop_server/1`, `send_response/4`, `send_data/4` for rejects, `h1:send_informational/4` for `100 Continue` (`h1:continue/2` does not apply, since h1 does not record `Expect` on upgrade and CONNECT requests), `h1:accept_upgrade/3` returning `{ok, Socket, Buffer}` and echoing the request's `Upgrade` token in the 101, and `h1:accept_connect/3` returning `{ok, Transport, Socket, Buffer}`, then `h1_upgrade:send_capsule/4` and `h1_capsule:decode/1` on the raw socket.

Client calls: `h1_client:connect/3`, `h1:wait_connected/2`, `h1:upgrade/4` returning `{ok, Sid, Socket, Buffer, RespHeaders}`.

Assumptions:

- The dispatch `handler` fun runs in a spawned process per request and receives plain header names (`host`, `connection`, `upgrade`), which `masque_h1_server` compares case-insensitively.
- `h1:request_version/2` (0.11.1) returns the HTTP version a request arrived with; the listener uses it to refuse HTTP/1.0 requests on upgrade paths with 400.
- A reject is a response with `connection: close`, which makes it the connection's last response: h1 closes the connection once it is written, first draining what the client sent past the request so a reset cannot destroy the response (0.12/0.13, h1's `docs/closing.md`). The listener does not call `close/1`, which stops the connection at once.
- `accept_upgrade/3` writes the 101 and `accept_connect/3` the 200, and both move the socket's controlling process to the caller, which is the session. `Buffer` holds bytes already read past the header block; for a classic CONNECT it includes tunnel bytes the client sent right after the request (0.13.0; before, h1 read them as HTTP and answered 400).
- While an upgrade or CONNECT waits for `accept_upgrade/3` or `accept_connect/3`, h1 does not read the socket, so a client that leaves during the session's start is noticed only when the session accepts.
- On the client, `h1:upgrade/4` returns `{error, {http_status, Status, Headers}}` when the server refuses the upgrade (0.13.1); the h1 UDP and IP clients report it as `{handshake_rejected, Status, _}`. It returns `{error, no_upgrade_header}` when the `Upgrade` header is absent, which is how h1 answers an HTTP/1.0 request that carried one (h1 0.11.1 ignores the field, RFC 9110 §7.8).
- `h1_capsule:decode/1` returns `{ok, _, _}` or `{more, _}` in practice. Its spec also allows `{error, _}`, which the h1 sessions do not handle.

## When you bump a dependency

1. Check that `quic_h3` and `h2` still offer `flow_control => manual` and `consume/3` (CONNECT-TCP relies on them), and that `quic_h3` still sends `{send_ready, StreamId}` after a `send_queue_full` refusal.
1. Re-read the moduledocs of `quic_h3`, `h2` or `h1` for the calls and messages above. Pay special attention to `set_stream_handler` defaults, which process runs the `handler` and `connection_handler` funs, where connection-level events are delivered, and the GOAWAY behaviour.
2. Check whether the published types now cover the options masque passes; drop `-dialyzer` exemptions that are no longer needed.
3. Run `rebar3 dialyzer`, then the suites that exercise the transport edges: `masque_lifecycle_SUITE` (close, reset, FIN, GOAWAY, early data), `masque_compliance_SUITE`, `masque_h1_SUITE`, `masque_tcp_h1_SUITE`, `masque_backpressure_SUITE`, `masque_upstream_pool_SUITE`, the `masque_ip_*_SUITE` and `masque_udp_bind_compliance_SUITE`. See [testing](testing.md).
4. Record the bump in `CHANGELOG.md`.

Next: [pool](pool.md).
