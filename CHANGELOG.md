# Changelog

All notable changes to `masque` are recorded here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Breaking

- A listener with the built-in relaying handlers no longer starts on a
  public address without authentication: it relayed to any public host for
  anyone who could reach it. Give it an `authenticate` fun, bind it to a
  loopback address with the new `ip` option, or set `public_relay => true`
  when an open relay is what you want.
- CONNECT-TCP clients on HTTP/3 and HTTP/2 use the draft -18 capsule
  framing by default; set `tcp_framing => raw` for proxies of older drafts.
  On HTTP/1.1 nothing changes: a classic CONNECT first, and the capsule
  upgrade when the proxy asks for it.
- The wildcard target of CONNECT-IP and Connect-UDP-Bind is sent as `%2A`,
  as RFC 9484 erratum 8444 and the Connect-UDP-Bind draft require. Proxies
  still accept a bare `*`.
- A CONNECT-UDP peer that sends a UDP payload larger than 65527 bytes now
  has its tunnel aborted, on the proxy and on the client, as RFC 9298
  requires. Such payloads used to be dropped and the tunnel kept going.
- Refusals carry a more precise Proxy-Status, as RFC 9209 asks: a
  malformed request is a request error, an authentication refusal a denied
  request, an unreachable target says whether it refused, was unroutable or
  timed out, and a handler crash is an internal error. Only a name that does
  not resolve is still a DNS error. A CONNECT-UDP request for a private or
  the proxy's own address now gets 403 instead of 502, and a CONNECT-TCP
  connect timeout 504 instead of 502.
- CONNECT-IP proxies now lower the TTL or hop limit of the packets they send
  into the tunnel, not of the client's packets, as RFC 9484 says. Replies
  and injected packets reach the client one hop lower, and a client packet
  with one hop left is forwarded. `ttl_decrement => decapsulation` keeps the
  old behaviour.
- A CONNECT-TCP tunnel whose owner process crashes is now aborted, so the
  target sees a reset instead of a clean close. An owner that exits normally
  still closes it gracefully.

### Changed

- masque now uses `instrument` 2.0.0. Its metrics export to Prometheus under
  their own names with the attributes as labels; dashboards using the older
  combined names must be updated. `instrument` now also starts
  `hackney`. h2 0.15.1 notices a vanished peer at once instead of after
  about five seconds.
- masque now uses quic 3.4.0. Over HTTP/3, a request the client cancels
  while the proxy is still answering it no longer keeps running, datagrams
  that arrive after the peer has ended its side of a tunnel are dropped, as
  RFC 9297 requires, and bursts of small datagrams share packets, so they
  are less exposed to loss. The listener also holds up better against
  floods of new connections and misbehaving peers.
- masque uses h2 0.18.3 and h1 0.13.1, and with them and quic 3.3.2 connections use less CPU and memory, idle ones most of all, and drop old encryption keys as soon as they are no longer needed. An HTTP/3 peer that sends a malformed datagram now has its connection closed, as RFC 9297 requires. Over HTTP/3, a peer
  certificate issued for another purpose than TLS is now refused. A UDP
  payload is checked against what the network path carries now rather than
  the peer's advertised limit, so a large payload on a new connection is
  refused as too large until path MTU discovery confirms bigger packets.

### Added

- `masque:abort/1` ends a CONNECT-TCP tunnel abruptly, so the proxy resets
  the target instead of closing it cleanly. Use it when the connection you
  relay was reset or timed out.
- CONNECT-IP proxies answer ICMPv6 echo requests to the all-nodes address or
  their link-local address (new `link_local_address` option), so a client's
  tunnel MTU check succeeds, and send ICMP Destination Unreachable for
  packets their policy drops, at most 10 a second per tunnel by default
  (`icmp_rate_limit`).
- CONNECT-IP clients take `source_filter` to drop packets from the proxy
  whose source is outside the prefixes the client assigned to it.
- Reverse connect agents drop requests their owner never answers after
  `pending_request_timeout_ms` (30 seconds by default), and accept templates
  may hold other variables, filled from `uri_vars`.
- The request map handlers get has a `transport` key: `h3`, `h2` or `h1`.
- Listeners take an `authenticate` fun, called for every tunnel request
  with its headers, peer and certificate; what it returns reaches handlers
  as `identity`. Listeners also take `ip` to bind one address.
- HTTP/2 and HTTP/1.1 handlers now see the client's certificate as
  `peer_cert` when the listener asks for client certificates, as HTTP/3
  handlers already do.
- HTTP/1.1 listeners take h1's own limits before the upgrade (TLS
  handshake, request and idle timeouts, header sizes), so slow or
  oversized clients can be dropped sooner.
- A CONNECT-TCP tunnel on HTTP/3 tells its owner when a full send queue
  has drained, so the owner knows when to send again instead of polling.
- CONNECT-TCP clients take `rx_backlog` (64 by default): how many
  messages may wait in the owner's mailbox before the tunnel stops reading
  from the proxy.
- The UDP proxy handlers take `dont_fragment` (on by default) to control
  whether the kernel may fragment the packets they send.
- A reverse connect agent takes `max_pending_requests` (64 by default):
  requests past it are declined for you.
- HTTP/3 listeners and clients take QUIC options. A listener can pick its
  certificate per server name, carry more than 100 tunnels per connection,
  or require client certificates. A client can set a certificate or idle
  timeout, and resume a previous connection with a session ticket, which
  it now hands to you after each handshake.
- HTTP/2 and HTTP/1.1 listeners take TLS options, for example to pick the
  certificate per server name.
- CONNECT-TCP now also speaks the latest draft (connect-tcp-18, about to
  become an RFC), where bytes travel in capsules and HTTP/1.1 uses an
  upgrade. Listeners answer both forms; clients choose it with a new
  option and keep the earlier form by default. In this form HTTP/1.1
  tunnels can half-close, an aborted tunnel resets the target instead of
  closing it cleanly, the proxy confirms a request before reaching the
  target, tries a target's IPv6 and IPv4 addresses in parallel, reports
  refused targets as forbidden, and accepts data of any size without
  holding it in memory. Clients can also speak the protocol names of two
  earlier drafts, for peers that still use them. An HTTP/1.1 client whose
  proxy refuses classic CONNECT now retries with the new form and
  remembers that proxy.

- Reverse connect (draft-rosomakho-masque-reverse-connect): a client
  behind NAT or a firewall can keep a control channel open to a proxy
  and accept TCP connections and UDP flows through it. Listeners offer it when asked,
  authenticate each client through a new handler, and let the
  application request connections and read and write them with the usual
  calls and flow control. Clients open the channel, accept or decline
  each request, advertise their services, and on HTTP/3 move the
  connection to a new network with the streams on it.

### Fixed

- The built-in CONNECT-IP handler no longer gives a client a reserved
  address of a subnet pool: the first one, which is the subnet-router anycast
  address in IPv6 and the network address in IPv4, nor the IPv4 broadcast
  address. The first client of a pool now gets the `.1` or `::1` address.
- HTTP/1.1 clients now refuse a 101 that does not carry `Connection: Upgrade`
  and a single `Upgrade` naming the protocol they asked for, as RFC 9298,
  RFC 9484 and the CONNECT-TCP draft require.
- The Capsule-Protocol header is read as a Structured Field Boolean, so a
  peer that adds parameters to it is no longer refused.
- Clients refuse a 204, 205 or 206 answer and any success answer with
  Transfer-Encoding, and listeners answer 400 to a capsule request that
  carries a body field (RFC 9297). The HTTP/1.1 listener also refuses a
  request with more than one Host header.
- Chained proxies pass an upstream refusal on with its status, and their Via
  entry names the protocol the request arrived on.
- URI templates with spaces, control characters or DEL are refused.
- CONNECT-IP: ICMP now passes a tunnel scoped to one IP protocol; it used to
  be dropped.
- CONNECT-IP: protocol scoping looks past every IPv6 extension header,
  including Mobility, HIP and Shim6.
- CONNECT-IP: a "no address" answer from the proxy, the client or a relay
  withdrew every address the peer held. Such answers now repeat the
  addresses still assigned.
- CONNECT-IP: every address request now gets an answer, also when the
  handler has no address callback or leaves some requests out, and a client
  answers proxy requests beyond 64 instead of ignoring them.
- CONNECT-IP: overlapping routes made the route advertisement fail without a
  trace. Routes are now sorted and merged first, and an advertisement that
  cannot be sent is logged.
- CONNECT-IP over HTTP/3: a packet too big for the tunnel is dropped and ICMP
  Packet Too Big goes back to its sender, instead of being lost silently.
- CONNECT-IP relays now pass the client's address assignments and route
  advertisements upstream, relay upstream address requests and their
  answers, and pass on empty address assignments.
- CONNECT-TCP over HTTP/1.1 in capsule framing: closing a tunnel now ends it
  cleanly. The proxy used to take it as an abort and reset the target.
- CONNECT-TCP clients reset aborted streams with the error codes the draft
  requires, pooled streams included.
- The HTTP/1.1 CONNECT-TCP upgrade sends the proxy credential as
  Authorization, as the draft requires; classic CONNECT still sends
  Proxy-Authorization.
- CONNECT-TCP: trailer fields on a tunnel, and invalid capsules that arrive
  with the HTTP/1.1 101, now abort the tunnel instead of being ignored. On a
  cleartext HTTP/1.1 listener an aborted capsule tunnel ends with a TCP
  reset.
- Connect-UDP-Bind: the proxy always sends the Connect-UDP-Bind header on an
  accepted bind, and a custom handler that gives no public address gets a
  500 instead of a bind the client would refuse. A Proxy-Public-Address
  spread over several header lines is read in full.
- Connect-UDP-Bind: neither side registers a compression context for a peer
  the other side already registered, and the proxy no longer opens
  compressed contexts after closing the client's uncompressed one itself.
- Connect-UDP-Bind: the `max_compression_contexts_in` and
  `max_compression_contexts_out` listener options now work; they were
  accepted and ignored.
- Connect-UDP-Bind: an HTTP/2 or HTTP/3 client crashed when a context-zero
  datagram arrived in a capsule on an unscoped bind, instead of closing the
  tunnel.
- An HTTP/1.0 request that asks for an upgrade is answered 400. It used to be
  upgraded, although HTTP/1.0 has no upgrade mechanism (RFC 9110).
- CONNECT-TCP over HTTP/2: a client that sent trailers after the 2xx left the
  tunnel and its target open until the idle timeout. The tunnel now ends at
  once and the target is reset.
- An HTTP/1.1 refusal could be lost: when the client had already sent more
  data, such as early tunnel bytes, the proxy closed the connection at once
  and the client could see a reset instead of the error. The proxy now
  closes after the response, once the client has read it.
- An HTTP/1.1 CONNECT-UDP or CONNECT-IP tunnel the proxy refused was reported
  as a closed connection, without the status. The client now reports the
  refusal with the proxy's status, for example 403 or 502, as over HTTP/2
  and HTTP/3.
- Classic HTTP/1.1 CONNECT: tunnel bytes sent in the same write as the
  request now reach the target. They used to be read as HTTP and refused.
- An HTTP/3 client refused by a proxy that requires client certificates now
  gets the proxy's reason at once, instead of failing in different ways or
  waiting for its connect timeout, and the proxy no longer logs an error for
  each client it refuses, which let any client fill its logs.
- An HTTP/3 connect could time out on a busy machine although the proxy was
  answering.
- Reverse connect: a bad accept template is refused when the channel opens,
  not at the first accept, and a decline that arrives after the proxy timed
  the request out no longer ends the control channel. An agent that ignored
  64 requests used to decline every new one for good.
- CONNECT-TCP over HTTP/2 in capsule framing moved data far more slowly
  than it should (a large upload took minutes instead of under a second):
  the proxy returned flow-control credit in pieces of a few bytes, so the
  client sent few-byte frames. Credit now goes back a full frame at a time.
- A client that stopped reading could make its session hold every datagram
  the proxy sent until memory ran out. In message mode, datagrams are now
  dropped and counted while the owner has 10 000 messages waiting.
- A crashing handler logged the request in its error report, headers and
  tokens included, and a peer able to make it crash could flood the logs.
  The report now names the callback and the error without values, and at
  most ten are written a second.
- Reverse connect request ids came from a predictable random source; they
  now come from a cryptographic one.
- A CONNECT-TCP client whose owner read slowly took everything the proxy
  sent into the owner's mailbox, with no limit: 32 MB arrived in a test
  where the owner read nothing. The tunnel now slows the proxy down until
  the owner catches up, in both delivery modes and on every transport,
  which also protects chained proxies whose client side is slow.
- A chained CONNECT-TCP tunnel whose next proxy stopped taking data
  retried every 5 ms forever, and those retries kept the tunnel from ever
  timing out as idle. It now waits for the next proxy to say it has room,
  backs off, ends the tunnel after 30 seconds without progress, and idles
  out as configured.
- A CONNECT-TCP proxy on HTTP/2 with a stream window smaller than 32 KB
  stalled: it held back flow-control credit waiting for 16 KB and the
  client could never send that much. Credit now comes back in steps that
  fit the window.
- A CONNECT-IP client that asked for a second address lost the first one:
  the proxy's answer listed only the new address, and RFC 9484 treats an
  address missing from an answer as withdrawn, while the proxy kept it
  reserved. Every answer now lists all the addresses the client holds.
- The UDP proxy let the kernel fragment packets larger than the path MTU,
  which RFC 9298 forbids. Its sockets now set Don't Fragment on Linux,
  macOS and FreeBSD, and such packets are dropped.
- An HTTP/3 client that reset its request or closed its connection while
  the request was being dispatched could log a handler error on the proxy.
  These disconnects are now quiet.
- Checking whether a client's receive queue was full took longer the fuller
  the queue was, so a busy queue-mode session spent more and more time on
  it. The check now takes constant time.
- A proxy that refused a tunnel just as the client went away logged a crash
  report.
- Pooled HTTP/2 tunnels failed when the proxy allowed fewer concurrent
  streams than the pool expected, instead of opening another connection.
  Pooled connections, on HTTP/2 and HTTP/3, are now offered again as soon
  as the proxy has room, which needs quic 2.6.1 and h2 0.15.0.
- A reverse connect agent whose proxy allows few streams at a time failed
  accepts once that many were open. An accept now waits up to five
  seconds for a stream to free up.
- An HTTP/2 or HTTP/1.1 listener started from a short-lived process
  stopped accepting connections as soon as that process exited. It now
  keeps serving until you stop it. This comes from the update to h2 0.15.0
  and h1 0.10.0; h2 0.13.0 and 0.12.7 also close connections of peers that
  flood SETTINGS frames or force stream resets (CVE-2019-9515,
  CVE-2025-8671).
- A client could get past the per-connection tunnel limit on HTTP/3 by
  resetting streams while their tunnels were starting, and so hold far
  more sockets and lookups on the proxy than the limit allows.
- A client could stall a Connect-UDP-Bind tunnel for hours by not reading
  its responses, and a proxy write could wait for ever when the client
  kept the rest of its connection busy. Blocked writes now give up.
- Datagrams sent on a CONNECT-TCP or reverse connect stream kept the
  tunnel from ever idling out. They are now dropped.
- When a client dropped its connection while packets were still on their
  way, every tunnel on it logged a crash report. A handler crash was also
  reported three times; it is now reported once.
- A reverse connect accept stream that nobody waited for any more was
  killed, which left an HTTP/2 tunnel slot taken until the connection
  closed. Requests left behind by a control channel that was killed are
  now cleaned up too.
- A handler that took longer than 30 s to accept a tunnel was reported
  to the client as a failed DNS lookup; it is now a gateway timeout (504)
  on HTTP/3 and HTTP/2.
- CONNECT-UDP, CONNECT-IP and Connect-UDP-Bind clients on HTTP/1.1 could
  hang for ever on a proxy that stopped reading. Their writes now give up
  after 30 s and the tunnel ends.
- A proxy could grow a reverse connect agent's memory without limit by
  sending connection requests, or flood a client's mailbox with capsules
  or repeated CONNECT-IP updates. All of these are now bounded.
- HTTP/3 tunnels on a shared connection, and the streams a reverse
  connect agent accepted, were not told when that connection was closed
  on the client side, and crashed on their next write. Connections a
  restarted pool no longer knew about stayed open.
- Against a proxy that allows fewer than 100 streams per connection,
  pooled tunnels failed once the connection was full instead of opening
  another one. A tunnel joining a connection still being opened now waits
  no longer than its own connect timeout.
- CONNECT-UDP, CONNECT-IP and Connect-UDP-Bind clients refused a tunnel
  when the proxy sent an informational response (such as 103 Early
  Hints) before accepting it.
- The CONNECT-IP address registry accepted registrations while it was
  restarting without recording them, so two sessions could be given the
  same address.
- An HTTP/3 client that changed networks several times in a row could be
  left unable to move again, mostly on a busy machine. This comes from the
  update to quic 2.5.0, which also fixes slow decoding of large HTTP/3
  headers that a peer could use to tie up the proxy.
- An HTTP/3 listener set to require client certificates let in clients
  without one, and handlers never saw the certificate. It now refuses
  them, and handlers get the client's certificate. Such a listener must
  be given the trust anchors to check certificates against, or it will
  not start. This also comes from quic 2.5.0.
- Connect-UDP-Bind follows the latest draft (connect-udp-listen-16):
  the proxy refuses to register a compressed peer its policy would
  block, answers registrations it cannot take (too many, wrong address
  family) with a refusal instead of ending the tunnel, treats a reused
  context id as an error and drops datagrams on closed ones as the
  draft asks, aborts a tunnel that misuses context zero, accepts
  parameters on the
  Connect-UDP-Bind header, and no longer loses compression replies when
  the connection is busy.
- Tunnels that end normally, because the target closed, the peer reset
  or a timer ran out, no longer log an error report. A busy proxy logged
  one for nearly every finished connection.
- CONNECT-TCP clients on HTTP/3 now send keepalives themselves. A quiet
  tunnel stayed open only because the proxy sent them.

## [0.9.0] - 2026-11-06

0.8.0 was tagged but never published to Hex. Upgrade from 0.7.0 straight
to this release; its notes below and those of 0.8.0 both apply.

### Fixed

- Bytes a client sends right after an HTTP/1.1 tunnel opens are no longer
  lost. They could arrive while the socket was being handed over and
  disappear, under load. This comes from the update to erlang_h1 0.9.2.
- CONNECT-TCP tunnels no longer die under heavy traffic in both
  directions. Against a target that writes back while it is being
  written to, such as an echo service, the proxy stopped reading the
  target and the tunnel ended after 30 s, on every transport. The h1
  client could also block both ends of the connection against each
  other.
- HTTP/3 tunnels with no traffic stay open. A quiet tunnel was cut after
  30 s, long before the documented 300 s idle timeout, because nothing
  kept the QUIC connection alive. Both sides now send keepalives, and a
  client that disappears is still detected.
- A client that stops reading can no longer hold an HTTP/1.1 tunnel open
  forever. The proxy now ends such a tunnel after 30 s, as it already
  did on HTTP/2 and HTTP/3.
- Connect-UDP-Bind over HTTP/1.1 no longer loses replies from peers. The
  client dropped datagrams that arrived on a context it had opened
  itself, so nothing came back unless the proxy had opened one.
- A chained CONNECT-TCP tunnel no longer loses bytes when the upstream
  is slow. Bytes the upstream refused were silently dropped; they now
  wait, and the client is slowed down to match.
- A CONNECT-TCP tunnel over HTTP/3 is no longer reset when the path is
  slow. The proxy gave up after 30 s if its send queue had not drained by
  half, even while data was still flowing, so a download over a poor
  mobile link could be cut. It now only gives up after 30 s without any
  progress.
- HTTP/3 is several times faster on networks that reorder packets, as
  mobile networks do, connects in about one round trip there, and a
  network change made while there is no network no longer loses the
  connection. This comes from the update to quic 2.1.4.

### Added

- HTTP/3 tunnels can now survive a network change. Call the new migrate
  function when the client's network changes, and open streams and
  datagrams carry on from the new address, on CONNECT-TCP, CONNECT-UDP,
  CONNECT-IP and Connect-UDP-Bind. HTTP/2 and HTTP/1.1 cannot do this.
- A CONNECT-TCP handler can now keep the client's flow-control credit
  for received bytes and return it later, so it can finish writing them
  elsewhere without blocking the tunnel. See the handlers guide.

## [0.8.0] - 2026-11-02

### Security

- Updated the QUIC library to 2.1.3 and the HTTP/2 library to 0.12.5.
  This brings four QUIC security fixes: a session ticket could be used
  to log in on another listener in the same VM, a burst of closing
  connections could stall a listener, and a peer could fill a slow
  process's mailbox with stream data or datagrams. Open streams also
  keep working after a GOAWAY on both HTTP/3 and HTTP/2.

- Client: target hosts must be an IP address or a valid host name and
  ports 1..65535, so a user-supplied host can no longer inject into the
  h1 CONNECT request line; the h1 CONNECT-TCP session also refuses
  control characters there.

- Pool: the connection fingerprint uses the TLS options that take
  effect, so reordered duplicate `ssl_opts` (for example two `verify`
  values) can no longer share a connection dialed with other checks.

- Listeners default to `max_tunnels_per_connection => 100` on h3 and
  h2 (`0` still means no limit). **Breaking**.
- Every server session has an idle timeout (`idle_timeout_ms`, default
  300 s); traffic in either direction re-arms it. **Breaking** for h3
  and h2 tunnels that stayed open silently.
- CONNECT-TCP over h2 returns receive credit only as data reaches the
  target, and target writes time out after 30 s, so a stalled target no
  longer lets a client fill the session's memory.
- The h3 router drops datagrams for a session with 10 000 unprocessed
  messages (`masque_metrics:backlog_drop_count/0`).

- udp-bind: the listener `allow` policy applies to every peer, and a
  scoped bind only exchanges packets with its scoped target.

- The proxy host's own addresses (non-loopback interfaces, the new
  `self_addresses` option, bind `public_addresses`) are refused as UDP
  and TCP targets, CONNECT-IP destinations and udp-bind peers unless
  `allow_self => true`. **Breaking**.

- CONNECT-IP: a host name target only reaches its resolved addresses
  (static `routes` no longer widen it), and every destination must be
  public unless `allow_private`.
- CONNECT-IP: sources must be in an assigned prefix or in the new
  `allowed_source_prefixes`; `allow_private` no longer lets unassigned
  sources through. **Breaking**.
- CONNECT-IP: at most `max_assignments` addresses per version per
  tunnel (default 1); further requests get the address already held,
  and allocation probes a bounded number of candidates. **Breaking**.
- CONNECT-IP: a client ADDRESS_ASSIGN replaces the previous list
  (RFC 9484 section 4.7.1), bounded at 64 entries.
- CONNECT-IP: the h1 session bounds unanswered ADDRESS_REQUEST ids at
  64 like h3 and h2; new `allow_ip` target policy; h3 tunnels that
  cannot carry 1280-byte datagrams are refused.

- TLS: every client transport (h2, udp-bind on h1/h2/h3, pooled h2 in
  the racer, chain upstreams) now uses `verify_peer` with the system CA
  store, hostname check and SNI by default. **Breaking**: self-signed
  setups need `verify => verify_none` or `cacerts`.
- TLS: `cacerts` is honoured on h1 clients.
- CONNECT-IP: `'*'` and private prefix targets are rejected unless
  `allow_private => true`. **Breaking** default.
- CONNECT-IP: prefix targets drop packets to private destinations;
  hostname targets only reach their advertised routes.
- CONNECT-IP: packets from unassigned sources are dropped unless
  `allow_private`; sources are matched against the whole assigned
  prefix.
- CONNECT-IP: `masque_ip:is_public/1` also rejects `::/96`, `2002::/16`,
  `fec0::/10`, `3fff::/20` and `5f00::/16`.
- CONNECT-IP: the h1 listener resolves hostname targets like h3 and h2.
- udp-bind: the default peer filter uses `masque_ip:is_public/1`;
  loopback is dropped unless `allow_loopback`, other non-public peers
  unless `allow_private`; IPv4-mapped peers are checked as IPv4.
  **Breaking** default.
- Chain: relay loops are detected through a `via` header and rejected
  with 508 and Proxy-Status `proxy_loop_detected`.
- URI parsing: strict dotted-quad IPv4, no zone ids, digits-only ports,
  ipproto and prefix lengths, numeric-looking hostnames rejected, no
  double decoding of `%2A`.
- At most 64 pending ADDRESS_REQUEST ids per CONNECT-IP session.

### Changed

- Bumped `quic` 2.0.1 -> 2.1.0. CONNECT-TCP over h3 now has receive
  backpressure (`flow_control => manual` and `quic_h3:consume/3`), like
  h2, and a refused tunnel write waits for `send_ready` instead of
  polling.

- Documentation reorganised into Understand / Use / Change / Reference
  levels under `docs/`, with new concept, architecture, internals,
  testing, debugging and how-to pages, `CONTRIBUTING.md` and
  `test/README.md`. `docs/design.md`, `usage.md`, `api.md`,
  `connect_ip.md`, `connect_udp_bind.md`, `features.md` and `relay.md`
  are replaced by the new pages; version history from `features.md`
  moved here.
- Module docs are `-moduledoc` / `-doc` attributes in Markdown. Only
  `masque`, the handler behaviour and built-in handlers, the codecs, the
  URI modules, `masque_ip`, `masque_metrics` and `masque_errors` appear
  in the generated docs; the other modules are internal. `masque`
  exports the `h3_handler_fun()` and `connection_handler_fun()` types.
- Erlang/OTP 29 is now the only supported release (`minimum_otp_vsn`
  in `rebar.config`); CI runs tests, lint and dialyzer on OTP 29 only.
- Bumped `quic` 1.3.0 -> 2.0.1 and `h1` (erlang_h1) 0.6.2 -> 0.9.1.
- Bumped `h2` 0.9.0 -> 0.12.3.
- Bumped `instrument` 1.1.3 -> 1.1.5.
- Removed the unused `hackney` dependency.
- A handler callback that raises after `init/2` stops the session with
  `{handler_crash, Reason}` and resets the stream (closes the socket on
  h1), instead of logging and keeping the old handler state. Handler
  crashes are logged through `logger`. **Breaking**.
- `masque.tunnels.total`, `masque.tunnels.active` and
  `masque.tunnel.duration_ms` cover every server session (UDP, TCP, IP
  and udp-bind on h3, h2 and h1).
- Every listener copies the same top-level options into `handler_opts`
  (`handler_opt_keys/0` in `masque_server`); h2 now also copies `resolver`,
  `allow`, `family`, `connect_timeout` and `socket_opts`.
- `transports` must be a list of `h3`, `h2` and `h1`; anything else
  returns `{error, {invalid_opts, {transports, T}}}` instead of crashing
  the caller or dropping unknown entries. **Breaking**.
- Client sessions answer calls they do not support with
  `{error, not_ready}` (connecting), `{error, not_supported}` (open) or
  `{error, closing}` instead of crashing or leaving the caller waiting.
- `upstream_pool` is ignored for Connect-UDP-Bind (no pooled connection
  is checked out); pooled h3 owners default to 100 streams and report
  full on a transport `stream_limit` error.
- The h2 server now reads `:authority` and `:scheme` from the request
  headers and no longer falls back to the `host` header or a hard-coded
  `https` scheme. Both pseudo-headers are required, matching the h3 server.
- CONNECT-TCP: no `capsule-protocol` header in either direction; a 2xx
  carrying it fails with `{error, {bad_response, capsule_protocol}}` and
  `send_capsule/3` returns `{error, not_supported}`. **Breaking**.
- CONNECT-TCP: `{masque_closed, Sess, peer_fin}` means the peer finished
  sending; the session stays writable until `shutdown_write/1` or
  `close/1`. A half-closed tunnel idles out after 30 s (`eof_timeout`).
  h1 cannot half-close (OTP `ssl` limitation). **Breaking**.
- CONNECT-TCP: upstream errors and handler crashes reset the stream with
  `H3_CONNECT_ERROR` / `CONNECT_ERROR` instead of a FIN.
- CONNECT-TCP: a tunnel write that fails or stays blocked for 30 s resets
  the tunnel instead of dropping data.
- URI templates: adjacent variables, a variable before `{?...}` and a
  non-terminal `{?...}` are rejected at parse time; query-form templates
  require an exact path; IP templates only allow `target` and `ipproto`;
  udp-bind templates without host/port return `{error, bad_template}`.
  **Breaking**.
- `masque:connect/3` and `bind_connect/3` return `{error, Reason}` on
  dial failure instead of exiting, with the raw reason
  (`{connect, econnrefused}`, TLS alerts, `handshake_timeout`,
  `bad_upgrade_response`, `headers_too_large`, `bad_status_line`).
- h1 clients use one overall handshake deadline.
- `recv/2` returns unread data after the peer closes, then
  `{error, closed}`; it returns `{error, closed}` on a dead session. A
  closed queue-mode session lingers at most 30 s.
- Queue-mode datagrams are dropped once `rx_queue_limit` is reached; a
  CONNECT-TCP session ends with `{error, rx_overflow}`.
- Proxy handlers read sockets in `{active, N}` mode (`active_n`, TCP 16,
  UDP and udp-bind 32).
- The h1 server requires `Connection: Upgrade` on upgrade requests.
- Unknown `{reject, _}` reasons from `accept/1` map to 502.
- The router finalizes sessions asynchronously; handler output produced
  before the 2xx is held and sent after it.
- Upstream pool checkout returns `{error, timeout | {dial_failed, R} |
  {dial_crashed, {C, R}}}` instead of exiting, and dials more
  connections per fingerprint when owners hit `max_streams`.
- `release/3` in `masque_ip_session_registry` only frees ranges owned by the
  caller; `release/4` takes the owner pid.
- `masque_capsule:known/1` returns true for every implemented capsule
  type.
- ROUTE_ADVERTISEMENT validation is O(n log n).

### Added

- h2 and h1 listeners put the client address in the request map
  (`peer`), and the h1 listener takes a `fallback` fun for requests that
  are not MASQUE, like h3 and h2.

- `rx_queue_limit` connect option (default 1000 items); `masque:info/1`
  reports `rx_dropped` on datagram sessions.
- `checkout_timeout_ms` in `upstream_pool_opts` (default 60 s).
- `active_n` handler option on the TCP, UDP and udp-bind proxy handlers.
- CONNECT-IP forwarding: TTL / hop-limit decrement with ICMP Time
  Exceeded, `mtu` handler option (default 1500) with Packet Too Big /
  Fragmentation Needed, `ttl_zero` and `mtu_exceeded` drop counters.
- CONNECT-IP lifecycle events `peer_address_assigned` and
  `peer_routes_advertised`.
- `masque_chain_handler` forwards ADDRESS_REQUEST upstream and relays
  the prompted ADDRESS_ASSIGN back.
- `via_token` in chain `handler_opts` (one per chain listener by
  default), `masque_chain_handler:new_token/0` and `node_token/0`.
- udp-bind `max_pending_compression_responses` option (default 16).
- udp-bind drop counters: `masque_metrics:setup_bind_counters/0`,
  `bind_drop_inc/1`, `bind_drop_count/1`, `bind_drop_reasons/0`.
- `masque_ip:resolve_target/3`, `masque_ip_packet:scope_check/4`,
  `decrement_ttl/1`, `checksum/1`, `upper_layer/1`,
  `masque_icmp:frag_needed/2`, `is_error/1`,
  `masque_chain_handler:handle_address_request/2`.
- `client_opts/3` in `masque_tls` with an explicit ALPN list.
- `masque_uri:parse_ip_literal/1`, `parse_uint/2`,
  `masque_uri_template:var_names/1`.
- `masque_compression_table:install/3` (reports `close_proxy_id`
  conflicts), `mark_uncompressed_closed/1` and the
  `{error, uncompressed_closed}` result.
- `masque_ip_capsule` decode errors `non_canonical_prefix`,
  `route_range_reversed`, `{unknown_capsule_type, N}`; codec error atoms
  `bad_ip_version` and `unknown_capsule_type`.

### Fixed

- udp-bind: a scoped bind carries plain UDP to and from its target on
  context 0 (`masque:send/2` on the client, `handle_packet/2` and the
  `{send, Bytes}` action on the proxy); those datagrams were dropped.

- `1.2.3.4/0` is no longer accepted as a canonical prefix (capsules and
  CONNECT-IP targets).
- `masque_ip:is_public/1` also rejects 2001:2::/48, 2001:10::/28 and
  ::ffff:0:0:0/96.
- The CONNECT-IP address registry keeps its assignments across a
  restart of its process (its table is owned by `masque_sup`).

- Client: IP tuple targets work (they crashed session init);
  `timeout => infinity` is refused with `{invalid_opts, {timeout, _}}`
  instead of crashing (it is no longer in `connect_opts()`); bad
  arguments to `set_mode/2`, `send/3`, `send_capsule/3`, `send_to/3`
  return `{error, badarg}`; `bind_connect/3` validates its target; an h1
  upgrade timeout returns `handshake_timeout`; extra headers are
  filtered and sent lowercase on h2/h3; an empty DATA frame carrying FIN
  is not delivered as data; CONNECT-IP clients keep at most 64
  unanswered proxy ADDRESS_REQUEST ids.

- Pool: a connection that received GOAWAY is no longer handed out
  (`{error, goaway}`); a checkout that races the owner's idle timer is
  retried once (`owner_gone`); pooled h3 dials honour the connect
  `timeout`; data that overtakes the 2xx on a pooled stream is kept; a
  stream released after its FIN is no longer reset.
- CONNECT-TCP client: `close/1` waits up to 2 s for the proxy's FIN
  before closing its own connection, so the last bytes are not lost.

- A DATAGRAM capsule on an h3 stream is handled as an HTTP datagram by
  server and client sessions (RFC 9297 section 3.5).
- `max_capsule_size` applies to the capsule still being received, not
  to complete capsules in the same read (`masque_capsule:pending_size/1`).

- CONNECT-TCP: `family => auto` follows the resolved address (IPv6-only
  names work); an aborted tunnel aborts the target with RST (RFC 9113
  section 8.5) instead of FIN.
- CONNECT-UDP: an ICMP port unreachable no longer ends the tunnel.
- The h1 listener validates CONNECT-TCP hosts like h3 and h2.
- A relay ends a UDP or IP tunnel cleanly when the upstream closes
  cleanly.
- A listener name already used by another transport is refused with
  `{error, {name_in_use, Transport}}`, so drain flags cannot collide.
- Byte counters are reported by every server session.

- h2 and h1 session starts no longer run inside the session
  supervisor's call: a slow handler start (TCP connect, DNS, relay
  upstream) no longer holds up other tunnels, and a same-node h2 or h1
  relay no longer deadlocks.
- h2: a session that fails after its 200 no longer gets a 502 after it,
  and always gives its tunnel slot back; a failed stream claim stops
  the UDP and IP sessions instead of leaving them running.
- h3: init actions that end a tunnel during finalize keep the tunnel
  metrics balanced; the router no longer blocks up to 5 s stopping a
  cancelled session, and that session no longer resets a stream that
  already carries the 502; a dead router no longer crashes the
  request process.

- udp-bind: an ACK or CLOSE that crosses a local CLOSE no longer ends
  the tunnel; a proxy `compression_close` action removes the context;
  contexts are two-way on both sides (`send_to/3` uses proxy-opened
  contexts, the proxy accepts client datagrams on its own contexts);
  the client handles a conflicting proxy ASSIGN; `recv/2` timeouts no
  longer answer a waiter twice; no stray `masque_closed` after a failed
  handshake; `Proxy-Public-Address` is parsed as a Structured Field
  list with strict addresses.

- h1 and h2 clients dial an IPv6 literal proxy (`https://[::1]:443`)
  without `ssl_opts => [inet6]`.

- The UDP and TCP proxy handlers accept a resolver returning
  `{ok, [Address]}` (the listener-level shape); a listener `resolver`
  no longer causes 502 or skips the private-address check on TCP.
  `masque_ip:is_public/1` returns `false` for anything that is not an
  address.
- A peer reset of an h3 stream whose session is still starting answers
  the listener at once instead of after 30 s, and no longer leaves a
  running session behind.
- The udp-bind h1 server session applies the h3/h2 rules: cross-side
  conflict handling, the post-close rule, the pending-assign limit, the
  `{compression_assign, {IP, Port}}` action, drop counters and handler
  crash handling.
- `masque.tunnels.active` no longer drifts below zero for IP and h1 TCP
  tunnels, nor above it when an h1 udp-bind session fails in init.
- udp-bind clients bracket IPv6 proxy hosts in `:authority` / `Host`
  and drop `request_headers` that are reserved or contain CR/LF.
- A connecting udp-bind client session answers `info/1` and `close/1`.

- Sessions and upstream sockets end on connection close (h3, h2),
  GOAWAY, peer stream reset and a clean FIN.
- Client streams at or above a GOAWAY id close with `goaway`; lower ids
  keep running.
- Bytes buffered before a stream is claimed are no longer dropped.
- Handler output produced before the h3 2xx (target bytes, datagrams,
  capsules, IP packets) is held until the stream is finalized.
- udp-bind over h2 works end to end; udp-bind sessions survive messages
  before finalize, reset the stream on handler crashes, and clients
  close their connection on stop.
- udp-bind `send_to/3` uses the client's own uncompressed context.
- `[h3, h2]` racing works for `bind_connect/3`.
- h2 tunnel slots are released when a session fails to start.
- Server sessions stop only on their own router `'DOWN'`; other
  `'DOWN'` messages reach the handler.
- CONNECT-IP address allocation skips addresses already in the registry,
  so sessions sharing a pool get distinct addresses.
- CONNECT-IP never answers an ICMP error with an ICMP error.
- Chains relay upstream 508 as 508 and pass CONNECT-TCP half-close
  through; h1 Proxy-Status maps `loop_detected` and `upstream_timeout`.
  An h1-to-h1 self-loop still surfaces as 502 because the h1 client
  exits on the server's close.
- The racer leaves no stray messages, workers or sessions after a race,
  delivers events that arrive right after the 2xx to the owner, and
  reports the real failure reason.
- The upstream pool survives dial crashes and owner deaths during a dial.

## [0.7.0] - 2026-06-13

### Added

- HTTP/1.1 fallback for all three tunnel protocols. CONNECT-UDP
  (RFC 9298) and CONNECT-IP (RFC 9484) use HTTP Upgrade +
  RFC 9297 capsules; CONNECT-TCP uses classic HTTP CONNECT
  (RFC 9110 §9.3.6). Opt in per client call with
  `masque:connect(URL, Target, #{transports => [h3, h2, h1], ...})`
  and on the server with `masque:start_listener_h1/2`. The racer
  stages a tertiary h1 attempt after `h1_prefer_timeout_ms`
  (default 500 ms) behind the existing h2 head-start, giving
  Apple-style transport racing over classic HTTPS paths.
- `proxy_authorization` client opt for classic CONNECT-TCP over h1
  (`Proxy-Authorization` header passthrough).
- `masque_uri:build_authority/2` and `masque_uri:parse_authority_form/1`
  helpers. IPv6 literals get bracketed on outbound authorities and
  unwrapped on CONNECT request-targets.
- `masque:start_chain_listener_h2/2` and `start_chain_listener_h1/2`
  complete the chain-listener trio (h3 was already there). A
  Private-Relay-shaped ingress now takes the same one-liner shape
  on every transport.
- CONNECT-IP support in `masque_chain_handler`. Ingress tunnels with
  `protocol => ip` forward IP packets both ways, forward the
  egress's initial `ROUTE_ADVERTISEMENT`, and forward unprompted
  `ADDRESS_ASSIGN` entries (request_id = 0). Prompted ADDRESS_ASSIGN
  forwarding requires request-id remapping and stays out of this
  change; a client that expects the chain to round-trip a
  client-initiated `ADDRESS_REQUEST` has to wait for that follow-up.
- `examples/two_hop_relay.erl`: a standalone runnable two-hop relay
  (ingress + egress on loopback, self-signed certs, all three
  transports, UDP + TCP round-trip helpers). Demonstrates the
  Apple-Private-Relay shape as a 300-line reference.
- Opt-in upstream connection pooling for h2 / h3 MASQUE tunnels.
  Pass `upstream_pool => true` in `connect_opts()` (or in
  `upstream_opts` on `masque_chain_handler`) to share one pooled
  transport connection across many tunnels; each tunnel rides a
  fresh stream. h3 conns are always opened datagram-capable so
  CONNECT-UDP / -TCP / -IP can coexist on a single QUIC owner.
  Pool keys fingerprint `verify` / `cacerts` / `ssl_opts` / `alpn`
  so callers with different trust or ALPN stay isolated. h1
  bypasses the pool (1-tunnel-per-socket). Default behaviour is
  unchanged when the flag is absent.
- Client-side `request_headers` option on `masque:connect/3`.
  Prepends caller-supplied headers to the CONNECT (or GET+Upgrade
  on h1) request, so auth schemes that ride on the handshake
  (Privacy Pass `Authorization: PrivateToken ...`, proxy metadata)
  have a library-native hook. Reserved pseudo-headers are dropped
  and CR/LF in h1 values is refused to prevent header injection.
- Handler-side `{reject, Error, ExtraHeaders}` return form from
  `accept/1`. Lets an ingress attach challenge headers to rejected
  handshakes (`WWW-Authenticate: PrivateToken ...`, `Retry-After`,
  etc.) without leaving the library contract. Caller-supplied
  headers override the library's defaults on key collision. Works
  on all three transports.

### Changed

- `masque:start_chain_listener/2` now also sets the `tcp_handler`
  and `ip_handler` to `masque_chain_handler` so every protocol the
  client might pick is chained upstream. Previously only the UDP
  path was chained and TCP / IP fell through to the direct
  proxy handlers; callers that want the old split behaviour can
  still call `masque:start_listener/2` directly and set each
  handler. Same change applies to the new `_h2' and `_h1'
  wrappers.
- Build and test suite now run on OTP 29. The deprecated prefix
  `catch` operator was migrated to `try ... catch ... end` across
  the session modules. Dependencies bumped: `h1` moved to the hex
  `erlang_h1` 0.6.2 package, `h2` to 0.9.0, `instrument` to v1.1.3
  (OTP 29 support), `hackney` to 4.3.0, and `proper` to 1.5.0 for
  tests.

### Fixed

- Chained CONNECT-IP no longer drops the egress's initial
  `ROUTE_ADVERTISEMENT`. The ingress IP server session could
  forward the advertisement before it sent its own 200 and claimed
  the downstream stream, so the capsule went to a not-yet-open
  stream and was lost. Handler actions produced before finalize are
  now buffered and flushed in order once the stream is open.

## [0.6.0]

No release tag or date was recorded for this version; the entries below
were recovered from the former feature matrix (`docs/features.md`).

### Added

- CONNECT-IP drop-reason telemetry: inbound gating attributes drops to
  `bcp38`, `scope_target`, `scope_ipproto`, `malformed`, `forward_drop`
  and others, counted by `masque_metrics:ip_drop_inc/1` and
  `ip_drop_count/1` (OTP `counters`, independent of `instrument`).
- `lifecycle_fun` callback in the default IP proxy handler
  (`address_assigned`, `address_released`, `route_advertised`,
  `packet_dropped`) with matching counters.
- `masque_ip_session_registry`: maps assigned addresses and prefixes to
  the serving session, longest-prefix lookup, cleanup on session exit.
- `masque_ip:inject_packet/2`: push packets from any process to the
  client through the right server session (h1, h2, h3).
- Per-session prefix assignments honouring the requested prefix length,
  clamped by `min_assignable_prefix`.
- `forward_fun` may return `{actions, [forward_action()], State}`.

### Fixed

- URI template hardening, canonical prefix targets, route range
  validation, ADDRESS_ASSIGN/REQUEST canonical prefixes, malformed
  control capsule abort on the IP client, close-on-reject for rejected
  h1 CONNECT, optional `target` / `ipproto` variables, inbound packet
  scoping with IPv6 extension headers.

## [0.5.0] - 2026-04-19

### Added

- **CONNECT-IP (RFC 9484)** over HTTP/3 and HTTP/2. One listener can
  now serve CONNECT-UDP, CONNECT-TCP, and CONNECT-IP simultaneously;
  each has its own handler/template option pair (`ip_handler` +
  `ip_uri_template`).
- Bidirectional control plane per RFC 9484 §5 (both endpoints can
  send every capsule; site-to-site pattern from §8.2 works without
  workarounds): `masque:send_ip_packet/2`,
  `masque:request_addresses/2`, `masque:assign_addresses/2`,
  `masque:advertise_routes/2`, `masque:ip_info/1`.
- `masque_ip_capsule`: codec for `ADDRESS_ASSIGN` (0x01),
  `ADDRESS_REQUEST` (0x02), `ROUTE_ADVERTISEMENT` (0x03) with full
  §4.7.3 validation (ordering, disjointness, protocol-0 overlap).
- Generic URI-template engine `masque_uri_template` (Level-1 path
  placeholders, Level-3 `{?var1,var2}` query form, absolute-URI
  awareness); `masque_uri` re-seated on it with unchanged public
  API; new `masque_uri_ip` for CONNECT-IP (client-absolute,
  server-side path+query match pattern).
- Transport-generic IP sessions
  (`masque_ip_client_session`, `masque_ip_server_session`) that
  dispatch H2 / H3 on a single `transport` field, mirroring the TCP
  session architecture rather than cloning per transport.
- Default `masque_ip_proxy_handler`: round-robin address-pool
  allocator, listener-owned DNS resolution before `accept/1`
  (hostnames resolved, addresses stitched into `req()`,
  SSRF/BCP-38 policy runs on the resolved list), initial
  `ROUTE_ADVERTISEMENT` from config + resolution, BCP-38
  source-address filter on the inbound data plane, pluggable
  `forward_fun`.
- `masque_icmp`: RFC 792 + RFC 4443 error builders with correct
  invoking-packet truncation (548 B ICMPv4, 1232 B ICMPv6) and
  IPv6 pseudo-header checksum. Session `{icmp_error, ...}` action
  emits the resulting IP packet as a context-0 datagram.
- RFC 9484 §8 MTU check on the H3 client handshake - aborts with
  `{mtu_too_low, Got, 1280}` if the negotiated QUIC datagram size
  can't carry a 1280-byte IPv6 packet.
- Client `connect/3` validates target shape vs. protocol and
  forces `capsule-protocol: ?1` on CONNECT-IP (no way to accidentally
  dial without it).
- 9 ICMP eunit tests, 29 URI eunit tests, 24 capsule/datagram
  eunit tests, 3 CT cases for H3 CONNECT-IP, 3 CT cases for H2
  CONNECT-IP, 7 CT cases for RFC 9484 normative compliance.
- `docs/connect_ip.md` usage guide with the §-mapped compliance
  table; `examples/ip_echo.erl` runnable sample.

### Changed

- `listener_opts()` public type corrected: `cert` / `key` instead
  of the stale `certfile` / `keyfile` (the real listeners have
  read the former for several releases).
- `masque_handler:req()` extended with `protocol => ip`,
  `ip_target`, `ip_ipproto`, `resolved_addresses` keys.
- `masque_h2_session_sup` grew an IP branch so H2 CONNECT-IP
  tunnels land on the IP session module (previously defaulted to
  the UDP session, which silently dropped IP capsules).

## [0.4.0] - 2026-04-17

### Added

- CONNECT-TCP (draft-ietf-httpbis-connect-tcp) alongside CONNECT-UDP.
  One listener serves both protocols; the `:protocol` pseudo-header
  selects the handler. Client picks `protocol => tcp | udp` in opts.
- Unified API: `masque:send/2`, `masque:recv/2`, `{masque_data, Sess, Data}`
  for both protocols. No backward-compat aliases.
- `masque_tcp_proxy_handler`: bridges CONNECT-TCP tunnels to real
  TCP connections via `gen_tcp`.
- `masque_tcp_client_session`: client TCP session over h3 or h2.
- `masque_tcp_server_session`: per-tunnel TCP server session.
- 4 new CT cases: `tcp_echo_round_trip`, `tcp_large_transfer`,
  `tcp_target_closes`, `tcp_and_udp_same_listener`.

### Changed

- `send_packet`/`recv_packet`/`{masque_packet,...}` replaced by
  `send`/`recv`/`{masque_data,...}` everywhere. Breaking change.
- Server dispatches by `:protocol` to `udp_handler` or `tcp_handler`.

## [0.3.0] - 2026-04-17

### Added

- Server-side proxy chaining: `masque_chain_handler` relays each
  tunnel through an upstream MASQUE proxy, enabling two-hop
  topologies (Private Relay pattern). Convenience wrapper
  `masque:start_chain_listener/2`.
- 2 new CT cases: `chain_round_trip` (full Client-Ingress-Egress-UDP
  path) and `chain_upstream_failure_returns_502`.

## [0.2.0] - 2026-04-17

### Added

- HTTP/2 transport (`masque_h2_client_session`, `masque_h2_server`,
  `masque_h2_server_session`) using Extended CONNECT (RFC 8441) and
  DATAGRAM capsules (RFC 9297 S3.2) on the request-body stream.
- Apple-style transport racing: `masque:connect/3` accepts
  `transports => [h3, h2]` (default) and gives h3 a 250 ms head
  start before launching h2 in parallel. First 2xx wins; the loser
  is cancelled. Tunable via `prefer_timeout_ms`.
- `masque:start_listener_h2/2` and `masque:h2_handlers/1` for
  dedicated h2 listeners and integration into user-owned h2 servers.
- `masque_h2_session_sup` (simple_one_for_one under `masque_sup`)
  for proper OTP supervision of h2 server sessions.
- `set_owner/2` gen_statem call on both session modules so the
  transport racer can transfer ownership after a winning handshake.
- `erlang_h2` 0.4.0 as a required dependency (tag-pinned).

## [0.1.0] - 2026-04-16

First release. RFC 9298 CONNECT-UDP over HTTP/3, client + server.

### Added

- RFC 9298 Extended CONNECT handshake server and client, built on
  `erlang_quic`'s `quic_h3` stack.
- Client API on `masque`: `connect/2,3`, `send_packet/2,3`,
  `recv_packet/2`, `send_capsule/3`, `set_active/2`, `close/1`,
  `info/1`. Dual delivery modes: message (`{masque_packet, Sess, Data}`)
  and blocking queue.
- Server API: `start_listener/2` for a dedicated listener, plus
  `h3_handlers/1` returning `handler` and `connection_handler` funs
  for embedding MASQUE inside a user-owned `quic_h3:start_server/3`
  call. Optional `fallback` fun routes non-MASQUE requests to the
  caller.
- `masque_handler` behaviour: `accept/1` gate, `init/2`,
  `handle_packet/2`, `handle_capsule/3`, `handle_info/2`,
  `terminate/2`; actions include `send_packet`, `send_capsule`,
  `close_session`.
- Built-in `masque_udp_proxy_handler` that bridges tunnels to real
  UDP flows. Knobs: `allow`, `resolver`, `family`, `port`,
  `socket_opts`, `max_capsule_size`.
- URI template module accepting absolute `http(s)://…` or
  path-shaped templates; host validated as IPv4, IPv6, or LDH
  registered name (IPv6 zone IDs rejected).
- Per-HTTP/3-connection router (`masque_server_connection`) demuxing
  HTTP Datagrams and stream bytes to per-tunnel session processes
  keyed by stream-id; many tunnels per connection.
- Capsule protocol (RFC 9297) on both sides, with bounded incoming
  buffer (default 1 MiB).
- `Proxy-Status` (RFC 9209) header on handshake rejections
  (`dns_error`, `connection_timeout`, `destination_ip_prohibited`,
  `http_protocol_error`, …).
- Documentation: `README.md`, `docs/usage.md` (client modes, multiple
  tunnels, integration with an existing `quic_h3` server, handler
  lifecycle, error-code table), `docs/features.md` (RFC coverage
  matrix and security posture).
- Examples: `examples/udp_echo_proxy.erl`, `examples/udp_dig_client.erl`.
- Tests: 23 common_test cases (handshake, echo, real UDP round-trip,
  capsules, concurrency, load, boundary, integration, spoofing,
  oversize), 33 eunit cases, 3 PropEr properties on the codecs,
  skippable external-peer interop suite driven by `MASQUE_GO_BIN`.

### Security

- Handler `init/2` runs before the 2xx handshake response, so a
  tunnel only commits once DNS and socket setup have succeeded.
  Failures surface to the client as 502 instead of a silent broken
  tunnel.
- `masque_udp_proxy_handler` calls `gen_udp:connect/3` on the target
  so the kernel drops any inbound packet whose source does not match.
  A defensive application-level source check is in place as well.
- UDP payloads are clamped to the RFC 9298 §5 ceiling of 65527 bytes
  in both directions.
- Malformed or truncated capsules abort the HTTP/3 stream with
  `H3_MESSAGE_ERROR` (RFC 9297 §3.3).
- Client rejects 2xx handshake responses that carry `content-length`
  or `content-type`, or that drop the requested
  `capsule-protocol: ?1` header.
- UDP `udp_error` / `udp_closed` events, and terminal send failures
  (`closed`, `einval`, `enotconn`), close the tunnel promptly.

### Known limitations

- HTTP/3 only. HTTP/1.1 Upgrade and HTTP/2 transports are out of
  scope for v0.1.
- One QUIC connection per client session; multiplexing many tunnels
  through a single client-side QUIC handshake is a v0.2 item.
- MASQUE takes the H3 connection's `owner` slot, so it cannot share
  a single listener with another extension that also needs the
  owner (e.g. WebTransport). Use separate listeners on separate
  ports.
- Proxy chaining and per-tunnel authorization hooks deferred to
  v0.2.
- RFC 9484 (Proxying IP) will live in a separate library on top of
  `masque`, not here.

