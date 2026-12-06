V2Ray Transport is a set of private protocols invented by v2ray, and has contaminated the names of other protocols, such
as `trojan-grpc` in clash.

### Structure

```json
{
  "type": ""
}
```

Available transports:

* HTTP
* WebSocket
* QUIC
* gRPC
* HTTPUpgrade
* XHTTP

!!! warning "Difference from v2ray-core"

    * No TCP transport, plain HTTP is merged into the HTTP transport.
    * No mKCP transport.
    * No DomainSocket transport.

!!! note ""

    You can ignore the JSON Array [] tag when the content is only one item

### HTTP

```json
{
  "type": "http",
  "host": [],
  "path": "",
  "method": "",
  "headers": {},
  "idle_timeout": "15s",
  "ping_timeout": "15s"
}
```

!!! warning "Difference from v2ray-core"

    TLS is not enforced. If TLS is not configured, plain HTTP 1.1 is used.

#### host

List of host domain.

The client will choose randomly and the server will verify if not empty.

#### path

!!! warning

    V2Ray's documentation says that the path between the server and the client must be consistent, 
    but the actual code allows the client to add any suffix to the path.
    sing-box uses the same behavior as V2Ray, but note that the behavior does not exist in `WebSocket` and `HTTPUpgrade` transport.

Path of HTTP request.

The server will verify.

#### method

Method of HTTP request.

The server will verify if not empty.

#### headers

Extra headers of HTTP request.

The server will write in response if not empty.

#### idle_timeout

In HTTP2 server:

Specifies the time until idle clients should be closed with a GOAWAY frame. PING frames are not considered as activity.

In HTTP2 client:

Specifies the period of time after which a health check will be performed using a ping frame if no frames have been
received on the connection.Please note that a ping response is considered a received frame, so if there is no other
traffic on the connection, the health check will be executed every interval. If the value is zero, no health check will
be performed.

Zero is used by default.

#### ping_timeout

In HTTP2 client:

Specifies the timeout duration after sending a PING frame, within which a response must be received.
If a response to the PING frame is not received within the specified timeout duration, the connection will be closed.
The default timeout duration is 15 seconds.

### WebSocket

```json
{
  "type": "ws",
  "path": "",
  "headers": {},
  "max_early_data": 0,
  "early_data_header_name": ""
}
```

#### path

Path of HTTP request.

The server will verify.

#### headers

Extra headers of HTTP request.

The server will write in response if not empty.

#### max_early_data

Allowed payload size is in the request. Enabled if not zero.

#### early_data_header_name

Early data is sent in path instead of header by default.

To be compatible with Xray-core, set this to `Sec-WebSocket-Protocol`.

It needs to be consistent with the server.

### QUIC

```json
{
  "type": "quic"
}
```

!!! warning "Difference from v2ray-core"

    No additional encryption support:
    It's basically duplicate encryption. And Xray-core is not compatible with v2ray-core in here.

### gRPC

!!! note ""

    standard gRPC has good compatibility but poor performance and is not included by default, see [Installation](/installation/build-from-source/#build-tags).

```json
{
  "type": "grpc",
  "service_name": "TunService",
  "idle_timeout": "15s",
  "ping_timeout": "15s",
  "permit_without_stream": false
}
```

#### service_name

Service name of gRPC.

#### idle_timeout

In standard gRPC server/client:

If the transport doesn't see any activity after a duration of this time,
it pings the client to check if the connection is still active.

In default gRPC server/client:

It has the same behavior as the corresponding setting in HTTP transport.

#### ping_timeout

In standard gRPC server/client:

The timeout that after performing a keepalive check, the client will wait for activity.
If no activity is detected, the connection will be closed.

In default gRPC server/client:

It has the same behavior as the corresponding setting in HTTP transport.

#### permit_without_stream

In standard gRPC client:

If enabled, the client transport sends keepalive pings even with no active connections.
If disabled, when there are no active connections, `idle_timeout` and `ping_timeout` will be ignored and no keepalive
pings will be sent.

Disabled by default.

### HTTPUpgrade

```json
{
  "type": "httpupgrade",
  "host": "",
  "path": "",
  "headers": {}
}
```

#### host

Host domain.

The server will verify if not empty.

#### path

Path of HTTP request.

The server will verify.

#### headers

Extra headers of HTTP request.

The server will write in response if not empty.

### XHTTP

!!! question "Pasadizo only"

The `packet-up` mode of the XHTTP (SplitHTTP) transport of [Xray-core](https://github.com/XTLS/Xray-core/discussions/4113), for a CDN or a reverse proxy that buffers request bodies and so does not pass a streaming upload.

```json
{
  "type": "xhttp",
  "host": "",
  "path": "",
  "mode": "packet-up",
  "headers": {},
  "x_padding_bytes": "100-1000",
  "no_sse_header": false,
  "sc_max_each_post_bytes": 1000000,
  "sc_min_posts_interval_ms": 30,
  "sc_max_buffered_posts": 30
}
```

The downlink of a connection is the streaming response of one request `GET <path>/<session>`, where the session is a random UUID. The uplink is a series of requests `POST <path>/<session>/<seq>`, each with a part of the stream as its body and a sequence number that starts at 0. The server puts the bodies back in order.

The HTTP version comes from TLS: with the [TLS](/configuration/shared/tls/) of the outbound the client offers `h2` and `http/1.1` and uses the one the server chooses, and without TLS it uses HTTP/1.1. Set `alpn` in the TLS options to offer only one. The server accepts HTTP/1.1 and HTTP/2, with TLS or without it, so it also works behind a CDN or a reverse proxy that sends plain HTTP/1.1 to the origin. The reverse proxy must not buffer the response of the GET request.

A value written here as a range is a number, or a string `"from-to"` from which a random value is taken.

!!! warning "Difference from Xray-core"

    * Only the `packet-up` mode: no `stream-up`, no `stream-one` and no `auto`. An Xray-core peer must use `packet-up`, or `auto` where that selects it.
    * No HTTP/3, no XMUX options (`xmux`), no separate download settings (`downloadSettings`) and no browser dialer.
    * The session and the sequence number are always in the path, the padding of a request is always in the `Referer` header, and the upload is always the body of a `POST` request: `sessionPlacement`, `seqPlacement`, `uplinkDataPlacement`, `uplinkHTTPMethod`, `xPaddingObfsMode` and the options that belong to them are not implemented, and neither are `sessionIDTable`, `sessionIDLength`, `scStreamUpServerSecs`, `noGRPCHeader`, `serverMaxHeaderBytes` and `h2Params`.
    * The client does not add the headers of a browser. It sends the `User-Agent` of Go unless `headers` sets another.
    * The client keeps at most 4 POST requests without a response, where Xray-core has no limit.
    * The client fails a connection when a POST request has no response after 1 minute, which needs about 17 KB/s for a body of 1000000 bytes.
    * The server fails a POST request whose body sends no bytes for 15 seconds, and closes a connection that carries no request for 90 seconds.
    * The server keeps at most 1024 sessions that have POST requests but no GET request yet, with at most 64 MiB in their bodies together. A POST request over either limit gets `503 Service Unavailable`, and the client connection fails. A session that has its GET request does not count.

#### host

Host domain.

The client sends it as the `Host` header. The default is the server name of TLS, then the server address.

The server will verify if not empty.

#### path

Path of HTTP request.

The server will verify. The client appends the session and the sequence number, and keeps a query written after `?`.

#### mode

The mode of XHTTP. Only `packet-up` is available, and it is the default.

#### headers

Extra headers of HTTP request.

The server will write in response if not empty.

#### x_padding_bytes

A range. The length of the random padding of each request and each response.

The client sends the padding in the `Referer` header (`...?x_padding=XXX`), and the server sends it in the `X-Padding` header. The server refuses a request whose padding is outside its own range, also a request without padding, so the range of the client must be inside the range of the server.

`100-1000` is used by default. A range that ends at zero means the default.

#### no_sse_header

Server only. Do not send `Content-Type: text/event-stream` in the response of the GET request.

The server sends that header, `X-Accel-Buffering: no` and `Cache-Control: no-store` so that a reverse proxy or a CDN does not buffer or cache the response.

#### sc_max_each_post_bytes

A range. The largest body of one POST request, in bytes.

The client takes a value from the range for each connection and puts at most that many bytes in one request. The server refuses a request that is larger than the end of the range, so the value of the client must not be greater than the value of the server. It must also be smaller than the largest request body the CDN accepts.

`1000000` is used by default.

#### sc_min_posts_interval_ms

Client only. A range. The shortest time between two POST requests of one connection, in milliseconds. Writes made in the meantime go into one request.

`30` is used by default. A range that starts at zero, such as `"0-1"`, turns the wait off.

#### sc_max_buffered_posts

Server only. How many POST requests of one connection the server keeps while they wait for an earlier one or for the reader. A request that is this far ahead of a missing one closes the connection, and a client that sends faster than the server reads is held back.

`30` is used by default.
