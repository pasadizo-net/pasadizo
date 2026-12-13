---
icon: material/new-box
---

!!! question "Since sing-box 1.12.0"

### Structure

```json
{
  "type": "anytls",
  "tag": "anytls-in",

  ... // Listen Fields

  "users": [
    {
      "name": "sekai",
      "password": "8JCsPssfgS8tiRwiMlhARg=="
    }
  ],
  "padding_scheme": [],
  "tls": {}
}
```

### Listen Fields

See [Listen Fields](/configuration/shared/listen/) for details.

### Fields

#### users

==Required==

AnyTLS users.

#### padding_scheme

AnyTLS padding scheme line array.

The server sends its scheme to each client whose scheme differs, and the client applies it to the first writes of every session. `stop=<n>` ends the padding at write `n`. `<i>=<ranges>` gives the TLS records of write `i`; write 0 is the authentication request, whose padding length is drawn from the first range of line 0. Each range `min-max` is one record whose plaintext size is drawn from `[min, max)`, or is exactly `min` when both are equal. A record is filled with the write's data and, when the data runs short, with padding; `c` ends the write when no data is left. Data left after the last range is sent as it is.

Only the client pads: what the server sends is not shaped. A client starts with the default scheme and learns the server's on its first session, so that session is padded with the default.

Default padding scheme:

```json
[
  "stop=8",
  "0=30-30",
  "1=100-400",
  "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000",
  "3=9-9,500-1000",
  "4=500-1000",
  "5=500-1000",
  "6=500-1000",
  "7=500-1000"
]
```

The default does not look like any real server: no browser sends records of 500 to 1000 bytes after its first request. A scheme fitted to the records that real browsers send to one real HTTPS server makes the client's first records look like that server's clients. `cmd/internal/paddingfit` captures headless Chromium loading a site and fits a scheme to it; the steps are at the top of its `main.go`. This one is fitted to 24 connections of Chromium 156 to `www.apple.com` (eight pages, three loads each, 2026-12-12):

```json
[
  "stop=20",
  "0=36-36",
  "1=445-459",
  "2=9-9",
  "3=13-210",
  "4=44-93",
  "5=62-203",
  "6=69-94",
  "7=57-266",
  "8=60-208",
  "9=62-82",
  "10=62-81",
  "11=61-83",
  "12=66-85",
  "13=68-88",
  "14=61-72",
  "15=59-88",
  "16=61-169",
  "17=59-86",
  "18=60-158",
  "19=57-293"
]
```

Line 0 makes a 70-byte record, the size of the HTTP/2 preface, `SETTINGS` and `WINDOW_UPDATE` that Chrome sends first on every connection; line 1 is the size of the first request's `HEADERS` and line 2 of the `SETTINGS` acknowledgement.

A scheme sets record sizes only. It cannot make the client wait for the server, and it cannot shape what the server sends. A browser sends its request and then receives; an AnyTLS client sends the first data of the proxied connection as its third write at once, and for HTTPS that is a TLS ClientHello of about 2 KB, which does not fit in the 9-byte record of line 2 and goes out in the record after it. In a loopback test with Chromium through the proxy, the scheme above put 97 % of the first three client records inside the range of the real ones (the default: none), but the first 20 packets after the handshake stayed as far from the real ones as with the default.

#### tls

TLS configuration, see [TLS](/configuration/shared/tls/#inbound).
