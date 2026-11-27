# Extracting Messages from Encrypted Records

After ServerHello, the server sends four handshake messages, EncryptedExtensions, Certificate, CertificateVerify, and Finished, in encrypted records. On this page, we write the processing in `conn.go` with which the client reads and decrypts encrypted records and extracts the handshake messages from them one at a time.

## Encrypted Records and Handshake Messages

The client receives the handshake messages from the server one at a time and advances the handshake while checking their contents. However, the data flowing over the channel is in encrypted records. Therefore, we need processing that reads records, decrypts them, and extracts the handshake messages.

The problem in extracting messages from decrypted records is that the boundaries of records and the boundaries of handshake messages do not line up. [RFC 9846 §5.1](https://datatracker.ietf.org/doc/html/rfc9846#section-5.1) allows both putting multiple messages in one record and splitting one message across multiple records.

### Upper Limit on Record Size

[RFC 9846 §5.1](https://datatracker.ietf.org/doc/html/rfc9846#section-5.1) limits the length of plaintext that one record can carry to 2<sup>14</sup> bytes (16,384 bytes). On the other hand, the length of a handshake message body is expressed in 3 bytes of the header, so it can be up to 2<sup>24</sup> − 1 bytes (16,777,215 bytes). Certificate, which carries the server certificate and intermediate certificates in sequence, can exceed 16,384 bytes. In that case, the server splits Certificate across two or more records. Figure 1 is an example of sending a 20,000-byte Certificate split across two records. The two colored boxes are a single Certificate.

![Example of Certificate spanning two records. Record 2 starts with the second half of Certificate and has no handshake header at the beginning](./img/10.svg)

*Example of Certificate spanning two records*

Record 2 has no handshake message header at its start and begins in the middle of Certificate. Encryption and authentication tag verification are done per record, so the client reads a complete record before decrypting it. On the other hand, a decrypted record may contain only part of a handshake message.

## Implementation

### Overview of What We Build

We have already implemented `ReadRecord`, which reads records, `decrypt`, which decrypts them, and `UnmarshalHandshake`, which parses handshake messages. On this page, we combine them and split the receiving process into two stages. `readAndDecryptRecord` reads one record and decrypts it, and `readHandshake` accumulates the decrypted data in a buffer and cuts out handshake messages one at a time. Both handle the TCP connection and the receiving state, so we make them methods of the `Conn` struct.

Figure 2 shows the relationship between the methods built on this page and the existing functions. The two in the frame are the `Conn` methods built on this page, and the three in gray are existing functions. Solid arrows show the direction in which data is passed, and dotted arrows show which method calls which function.

```mermaid
flowchart BT
    TCP["TCP connection"] -->|bytes| RR["ReadRecord (record.go)<br/>reads one record"]
    RR -->|record| RDR

    subgraph Conn["Conn (conn.go)"]
        RDR["readAndDecryptRecord<br/>decrypts if a key is set"] -->|decrypted record| RH["readHandshake<br/>cuts out one message"]
    end

    RH -->|message| HS["Handshake processing"]

    HS -.->|calls| RH
    RH -.->|calls| RDR
    RDR -.->|calls| RR
    RDR -.->|calls| DEC["decrypt (record_protection.go)<br/>decrypts with AEAD"]
    RH -.->|calls| UH["UnmarshalHandshake (handshake.go)<br/>parses a message"]
    classDef existing fill:#f3f3f3,stroke:#999,color:#555
    class RR,DEC,UH existing
```

*From received bytes to handshake messages*

### The Struct Representing a Connection

Create `conn.go` and define the `Conn` struct, which represents a TLS connection.

::: code-group

```go [conn.go]
type Conn struct {
	conn         net.Conn
	in           *recordProtection
	handshakeBuf []byte
}
```

:::

The `conn` field holds the TCP connection, and the `handshakeBuf` field holds the bytes of handshake messages not yet cut out.

The `in` field holds the `recordProtection` used to decrypt records from the server. `recordProtection` holds the key, the iv, and the sequence number for records sent by the server, and decrypts one record with its `decrypt` method. However, `server_handshake_traffic_secret`, from which the key is made, cannot be derived until ServerHello is received. Therefore, `Conn` is created with the `in` field set to `nil`. Once the handshake processing has derived `server_handshake_traffic_secret`, it puts a `recordProtection` created with `newRecordProtection` into the `in` field. In other words, whether the `in` field is `nil` tells us whether we have moved on to the stage of decrypting records.

### Read and Decrypt One Record

`readAndDecryptRecord` reads one record, decrypts it if a key is set, and returns it as a `TLSPlaintext`.

::: code-group

```go [conn.go]
func (c *Conn) readAndDecryptRecord() (rec *TLSPlaintext, err error) {
	for {
		rec, err = ReadRecord(c.conn)
		if err != nil {
			return nil, err
		}
		if rec.Type != ContentTypeChangeCipherSpec {
			break
		}
	}
	if c.in == nil {
		return rec, nil
	}
	if rec.Type != ContentTypeApplicationData {
		return nil, fmt.Errorf("tls13: unexpected plaintext record type %d", rec.Type)
	}
	inner, err := c.in.decrypt(rec)
	if err != nil {
		return nil, err
	}
	return NewTLSPlaintext(inner.contentType, inner.content), nil
}
```

:::

In this book, we skip change_cipher_spec records, which are sent for compatibility with old middleboxes. When the `in` field is `nil`, there is no key yet, so the method returns the record it read as is. When a key is set, it decrypts the record with `decrypt` and rebuilds a `TLSPlaintext` from the actual type and content that were in the TLSInnerPlaintext. If a plaintext record arrives even though a key is set, it returns an error.

### Cut Out Handshake Messages

`readHandshake` takes out one handshake message and returns the parsed `Handshake` and the bytes `raw` to add to the transcript.

::: code-group

```go [conn.go]
func (c *Conn) readHandshake() (msg *Handshake, raw []byte, err error) {
	for !hasCompleteHandshake(c.handshakeBuf) {
		rec, err := c.readAndDecryptRecord()
		if err != nil {
			return nil, nil, err
		}
		switch rec.Type {
		case ContentTypeHandshake:
			c.handshakeBuf = append(c.handshakeBuf, rec.Payload...)
		case ContentTypeAlert:
			return nil, nil, fmt.Errorf("tls13: received alert record: % x", rec.Payload)
		default:
			return nil, nil, fmt.Errorf("tls13: unexpected record type %d during handshake", rec.Type)
		}
	}
	n := 4 + handshakeBodyLen(c.handshakeBuf)
	raw = c.handshakeBuf[:n]
	c.handshakeBuf = c.handshakeBuf[n:]
	msg, err = UnmarshalHandshake(raw)
	if err != nil {
		return nil, nil, err
	}
	return msg, raw, nil
}

func hasCompleteHandshake(buf []byte) (ok bool) {
	return len(buf) >= 4 && len(buf) >= 4+handshakeBodyLen(buf)
}

func handshakeBodyLen(buf []byte) (bodyLen int) {
	return int(buf[1])<<16 | int(buf[2])<<8 | int(buf[3])
}
```

:::

The header of a handshake message is 4 bytes: a 1-byte type and a 3-byte body length. `hasCompleteHandshake` uses the body length given in the header to check whether a whole message is available at the start of the buffer. `readHandshake` processes in the following order.

1. Check with `hasCompleteHandshake` whether a whole message is available in `handshakeBuf`. If it is, go to step 4.
2. Read one record with `readAndDecryptRecord`, decrypting it if a key is set. If the type is not handshake, return an error.
3. Append the record's content to the end of `handshakeBuf` and go back to step 1.
4. Cut out the first `n` bytes of `handshakeBuf` as `raw` and remove that part from the buffer.
5. Parse `raw` with `UnmarshalHandshake` and return `msg` and `raw`.

## Code Written on This Page

::: code-group

```[tree]
.
├── cmd/
│   └── main.go
├── go.mod
├── aead.go
├── bytes.go
├── client_hello.go
├── common.go
├── conn.go
├── extensions.go
├── handshake.go
├── key_schedule.go
├── record.go
├── record_protection.go
└── server_hello.go
```

```go [conn.go]
package tls13

import (
	"fmt"
	"net"
)

type Conn struct {
	conn         net.Conn
	in           *recordProtection
	handshakeBuf []byte
}

func (c *Conn) readAndDecryptRecord() (rec *TLSPlaintext, err error) {
	for {
		rec, err = ReadRecord(c.conn)
		if err != nil {
			return nil, err
		}
		if rec.Type != ContentTypeChangeCipherSpec {
			break
		}
	}
	if c.in == nil {
		return rec, nil
	}
	if rec.Type != ContentTypeApplicationData {
		return nil, fmt.Errorf("tls13: unexpected plaintext record type %d", rec.Type)
	}
	inner, err := c.in.decrypt(rec)
	if err != nil {
		return nil, err
	}
	return NewTLSPlaintext(inner.contentType, inner.content), nil
}

func (c *Conn) readHandshake() (msg *Handshake, raw []byte, err error) {
	for !hasCompleteHandshake(c.handshakeBuf) {
		rec, err := c.readAndDecryptRecord()
		if err != nil {
			return nil, nil, err
		}
		switch rec.Type {
		case ContentTypeHandshake:
			c.handshakeBuf = append(c.handshakeBuf, rec.Payload...)
		case ContentTypeAlert:
			return nil, nil, fmt.Errorf("tls13: received alert record: % x", rec.Payload)
		default:
			return nil, nil, fmt.Errorf("tls13: unexpected record type %d during handshake", rec.Type)
		}
	}
	n := 4 + handshakeBodyLen(c.handshakeBuf)
	raw = c.handshakeBuf[:n]
	c.handshakeBuf = c.handshakeBuf[n:]
	msg, err = UnmarshalHandshake(raw)
	if err != nil {
		return nil, nil, err
	}
	return msg, raw, nil
}

func hasCompleteHandshake(buf []byte) (ok bool) {
	return len(buf) >= 4 && len(buf) >= 4+handshakeBodyLen(buf)
}

func handshakeBodyLen(buf []byte) (bodyLen int) {
	return int(buf[1])<<16 | int(buf[2])<<8 | int(buf[3])
}
```

:::
