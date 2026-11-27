# Authenticated Encryption

This page covers the mechanism for detecting tampering with ciphertext and authenticated encryption (AEAD), which TLS 1.3 uses to protect records.

## The Problem of Tampering

Encryption keeps third parties from reading the contents of data. However, encryption alone cannot guarantee that the data has not been rewritten along the way.

For example, with a stream cipher, the ciphertext is the XOR of the plaintext and the keystream. If the attacker knows the value at some position in the plaintext, the attacker can change the decrypted plaintext to a chosen value by flipping the corresponding bits of the ciphertext. The attacker can make this change without knowing the key, and the receiver cannot notice the change even by looking at the decrypted plaintext.

To detect tampering, we need, in addition to encryption, a mechanism that confirms that the received data is exactly as it was sent. Using a secret key shared by the sender and the receiver, a check value that is hard for a third party to produce correctly can be attached to the data.

## Message Authentication Codes (MAC)

The mechanism that uses a shared key to attach a check value to data is the MAC (Message Authentication Code). Figure 1 shows the flow of detecting tampering with a MAC.

![Flow in which the sender and the receiver compute MAC values with the same key and compare them](./img/7.svg)

*Detecting tampering with a MAC*

The sender computes a MAC value from the message and the key, attaches it to the message, and sends it. The receiver recomputes the MAC value from the received message and the same key and compares it with the received MAC value. If the message has been rewritten, the MAC values normally do not match, and the tampering is detected. Because the attacker does not know the key, it is computationally hard for the attacker to produce the correct MAC value for a rewritten message.

MAC is not the name of a specific algorithm but a general term for mechanisms that authenticate messages with a key. Table 1 lists representative standardized MACs and where they are used.

| MAC | Defining document | Where it is used |
|---|---|---|
| HMAC | [RFC 2104](https://datatracker.ietf.org/doc/html/rfc2104) | TLS 1.2 and TLS 1.3, SSH, IPsec, JWT `HS256`, AWS API request signing |
| KMAC | [NIST SP 800-185](https://csrc.nist.gov/pubs/sp/800/185/final) | Standardized for systems that use SHA-3, but still rarely used |
| CMAC | [NIST SP 800-38B](https://csrc.nist.gov/pubs/sp/800/38/b/upd1/final), [RFC 4493](https://datatracker.ietf.org/doc/html/rfc4493) | Integrity protection in LTE and 5G, Bluetooth Low Energy pairing, IPsec |
| GMAC | [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) | IPsec and MACsec configurations that authenticate without encrypting |
| Poly1305 | [RFC 8439 §2.5](https://datatracker.ietf.org/doc/html/rfc8439#section-2.5) | As part of ChaCha20-Poly1305 in TLS 1.2 and TLS 1.3, SSH, WireGuard |

*Representative standardized MACs*

### Verification with a Plain Hash Is Dangerous

In software distribution, a distributor sometimes publishes a file's hash value as a checksum, and users compare it with the hash value of the downloaded file to confirm that the file has not been tampered with. Detecting tampering this way assumes that the published checksum itself is trustworthy. For example, if an attacker can rewrite the distributed file but cannot rewrite a checksum obtained through a separate trusted channel, comparing the two is useful.

On the other hand, on an unprotected channel, just sending a hash value along with a message cannot detect tampering. The attacker can rewrite the message and then compute and reattach the hash value of the rewritten message, so the receiver cannot notice the tampering. This is because a hash function has no key, and anyone can compute the same value. A MAC adds a key that only the sender and the receiver know to the input, so that the attacker cannot produce a correct MAC value.

## Authenticated Encryption (AEAD)

The mechanism that performs encryption and tamper detection as a single operation is AEAD (Authenticated Encryption with Associated Data).

In addition to encrypting, AEAD generates an authentication tag and verifies that the data has not been tampered with. The authentication tag plays the role of the MAC value. Figure 2 shows the flow of encryption and verification with AEAD.

![Flow in which the sender encrypts the plaintext with the key and nonce, computes an authentication tag from the ciphertext and AAD and sends it, and the receiver performs the same computation and compares the authentication tags](./img/8.svg)

*Flow of encryption and verification with AEAD*

The sender encrypts the plaintext using the key and the nonce. Next, the sender computes an authentication tag from the key, the nonce, the ciphertext, and the AAD (Additional Authenticated Data), attaches it to the ciphertext, and sends it. The receiver verifies the authentication tag using the key, the nonce, the received ciphertext, and the AAD. Whether the authentication tag is computed over the ciphertext or the plaintext depends on the algorithm. AES-GCM and ChaCha20-Poly1305 compute the authentication tag from the ciphertext, as in Figure 2.

The inputs and outputs of AEAD are defined in [RFC 5116 §2](https://datatracker.ietf.org/doc/html/rfc5116#section-2). RFC 5116 defines two AEAD operations: authenticated encryption and authenticated decryption. The inputs to authenticated encryption are the four in Table 2. The AAD is not encrypted and is used only to compute the authentication tag.

| Input | Meaning |
|---|---|
| Key | A secret key shared by the sender and the receiver |
| Nonce | A value never used twice with the same key. It does not need to be secret |
| Plaintext | The data to encrypt |
| AAD | Data that is not encrypted but is covered by tamper detection. It does not need to be secret |

*Inputs to AEAD authenticated encryption*

Like MAC, AEAD is not the name of a specific algorithm. AEAD is a general term for algorithms that have the inputs and outputs of RFC 5116 and perform encryption and tamper detection at the same time. Algorithms such as AES-GCM and ChaCha20-Poly1305 are AEADs.

## TLS 1.3 and AEAD

TLS 1.3 requires AEAD for encryption and tamper detection ([RFC 9846 §5.2](https://datatracker.ietf.org/doc/html/rfc9846#section-5.2)). The cipher suites defined in TLS 1.3 are the five in Table 3 ([RFC 9846 §B.4](https://datatracker.ietf.org/doc/html/rfc9846#appendix-B.4)).

| Cipher suite | AEAD algorithm | Cipher | Authentication (MAC) |
|---|---|---|---|
| `TLS_AES_128_GCM_SHA256` | AES-128-GCM | AES-128 (CTR mode) | GHASH (GCM) |
| `TLS_AES_256_GCM_SHA384` | AES-256-GCM | AES-256 (CTR mode) | GHASH (GCM) |
| `TLS_CHACHA20_POLY1305_SHA256` | ChaCha20-Poly1305 | ChaCha20 | Poly1305 |
| `TLS_AES_128_CCM_SHA256` | AES-128-CCM | AES-128 (CTR mode) | CBC-MAC (CCM) |
| `TLS_AES_128_CCM_8_SHA256` | AES-128-CCM (8-byte authentication tag) | AES-128 (CTR mode) | CBC-MAC (CCM) |

*Cipher suites defined in TLS 1.3*

[RFC 9846 §9.1](https://datatracker.ietf.org/doc/html/rfc9846#section-9.1) requires applications that support TLS 1.3 to implement `TLS_AES_128_GCM_SHA256` and recommends implementing `TLS_AES_256_GCM_SHA384` and `TLS_CHACHA20_POLY1305_SHA256`. In this book, we make `TLS_AES_128_GCM_SHA256` available.

## Implementation

Write `newAESGCM`, which takes a key and returns an AES-GCM `cipher.AEAD`, in `aead.go`. To use AES-GCM in Go, we combine the standard library packages `crypto/aes` and `crypto/cipher`.

1. Create an AES block cipher from the key with `aes.NewCipher` in `crypto/aes`.
2. Wrap the AES block cipher in GCM mode with `cipher.NewGCM` in `crypto/cipher`.

The `cipher.AEAD` returned by `cipher.NewGCM` is an interface that performs authenticated encryption and authenticated decryption. How to use the methods of `cipher.AEAD` is covered in [Encrypting and Decrypting Records](/en/05_aead/protection).

::: code-group

```go [aead.go]
package tls13

import (
	"crypto/aes"
	"crypto/cipher"
)

func newAESGCM(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead
}
```

:::

In this book, keys of the correct length are generated internally and passed in, so errors from `aes.NewCipher` and `cipher.NewGCM` are handled with `panic`. An implementation that accepts general input also needs a design that returns errors to the caller.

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
├── extensions.go
├── handshake.go
├── key_schedule.go
├── record.go
└── server_hello.go
```

```go [aead.go]
package tls13

import (
	"crypto/aes"
	"crypto/cipher"
)

func newAESGCM(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead
}
```

:::
