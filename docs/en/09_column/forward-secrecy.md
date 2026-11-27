# Column: Forward Secrecy

Forward secrecy is the property that even if a long-term private key leaks in the future, an attacker cannot decrypt communication that took place before the leak. A long-term private key is a private key that the server keeps using for years, such as the private key that corresponds to the public key in a certificate. Forward secrecy is also called Perfect Forward Secrecy.

## Key Exchange Without and With Forward Secrecy

In a TLS key exchange, the client and the server agree on a shared secret that serves as the material for symmetric keys. Figure 1 compares how keys are used in a key exchange without forward secrecy and in a key exchange with forward secrecy. The padlocks lined up in the center are individual connections (sessions).

![Difference between having and not having forward secrecy](./img/1.svg)

*Difference between having and not having forward secrecy*

The left side of Figure 1 is a key exchange without forward secrecy. In a key exchange without forward secrecy, the server also uses the certificate's key pair for the key exchange. Because the server keeps using the certificate's key pair for years, the shared secret of every connection is a value that can be derived with that single long-term private key. The RSA key exchange in TLS 1.2 and earlier is the kind of key exchange on the left side.

The right side of Figure 1 is a key exchange with forward secrecy. In a key exchange with forward secrecy, the server does not use the certificate's key pair for the key exchange. The client and the server create a temporary key pair for each connection, use it for the key exchange, and discard it when the connection ends. The private key of the temporary key pair is called the ephemeral private key, and the public key is called the ephemeral public key. A TLS 1.3 server uses the long-term private key at the right edge of Figure 1 only for the CertificateVerify signature. Because the long-term private key plays no part in computing the shared secret, an attacker who later obtains the long-term private key cannot derive the shared secrets of past connections. ECDHE in TLS 1.3 is the kind of key exchange on the right side.

However, if the client or the server keeps an ephemeral private key or a shared secret somewhere, the kept value takes on the same role as a long-term private key. Forward secrecy only holds once the values that are no longer needed are erased.

TLS 1.2 allowed both RSA key exchange, which has no forward secrecy, and ECDHE, which has forward secrecy. As stated in [RFC 9846 §1.3](https://datatracker.ietf.org/doc/html/rfc9846#section-1.3), in TLS 1.3 every key exchange that uses public keys has forward secrecy.

## Problems Without Forward Secrecy

With a key exchange that lacks forward secrecy, an attacker who records the communication and later obtains the long-term private key can decrypt all of the recorded communication. Figure 2 shows the flow of an attack that decrypts recorded communication later.

![The attacker records the handshake and ciphertext at the time of communication, and years later decrypts the recorded communication with the long-term private key obtained](./img/2.svg)

*An attack that decrypts recorded communication later*

Examples of how an attacker obtains a long-term private key are as follows.

- An attacker steals the private key by breaking into the server or by exploiting a software vulnerability. With [Heartbleed](https://heartbleed.com/) (CVE-2014-0160), a vulnerability in OpenSSL found in 2014, an attacker could read the certificate's private key from the server's memory.
- If the random numbers used when the server creates a key pair are predictable, an attacker can guess the private key. In a flaw in Debian's OpenSSL found in 2008 ([DSA-1571-1](https://www.debian.org/security/2008/dsa-1571)), the random numbers were predictable, so attackers could guess keys.
- With a sufficiently large quantum computer, an attacker can compute the long-term private key from the certificate's public key.

With a quantum computer, an attacker can also compute ephemeral private keys from recorded ECDHE ephemeral public keys, so recorded communication can be decrypted even with a key exchange that has forward secrecy. However, with a long-term private key, the attacker only needs to compute one key to decrypt all recorded communication, while with ECDHE the attacker must compute a new ephemeral private key for each connection. As a countermeasure, there are key exchanges such as X25519MLKEM768 from [RFC 10024](https://datatracker.ietf.org/doc/html/rfc10024), which combine a conventional key exchange with a quantum-resistant scheme.
