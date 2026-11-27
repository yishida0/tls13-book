# Digital Signatures

In the real world, we can confirm someone's identity by checking the information and photo on their ID. On the Internet, however, presenting a digital certificate does not by itself confirm identity, because digital data can be copied without any loss.

Anyone can copy and present a digital certificate issued by a certificate authority. So the party that presents a digital certificate is not necessarily its legitimate owner.

What we need, then, is to confirm that the digital certificate is genuine and that the peer holds the private key that matches the certificate. This confirmation uses a technology called digital signatures.

This page explains the technology called digital signatures, a kind of electronic signature.

## Digital Signatures and How They Work

A digital signature is a value generated with a signature algorithm from the signer's private key and the data to be signed. Using the signer's public key, the receiver can verify that the data was signed with the private key that matches that public key and that the data has not been changed since it was signed (based on the definition of "digital signature" in [RFC 4949](https://datatracker.ietf.org/doc/html/rfc4949#section-4)).

Like public key encryption, digital signatures use a pair of a public key and a private key, but with digital signatures the private key creates the signature and the public key verifies it.

![How digital signatures work](./img/11.svg)

*Generating and verifying a digital signature*

Signatures are generated and verified in the following steps. Here we use, as an example, a scheme that creates the signature from a hash of the document.

1. The signer computes the hash of the electronic document to send and creates a signature using that hash and the signer's own private key. The signer sends the electronic document and the signature, and gives the public key to the verifier in advance
2. The verifier computes the hash of the received electronic document independently
3. The verifier verifies using three things: that hash, the received signature, and the signer's public key. If the signature was created with the private key that matches that public key, and its content matches the locally computed hash, verification succeeds

When verification succeeds, we learn two things. First, the signature was created with the private key that matches the public key used for verification. Second, since changing the document would make signature verification fail, we know the document has not been tampered with since it was signed.

However, signature verification alone does not tell us who owns the public key used for verification. The owner of the public key must be confirmed in some other way.

Many signature schemes use a hash of the document because it keeps the size of the data the signature algorithm handles small. A hash has a fixed length regardless of the document's length, so even for a long document the signature can be computed over data of a fixed size. However, some schemes, such as Ed25519, pass the whole document to the signature algorithm and compute the hash inside the algorithm.

::: danger About the explanation "encrypt with the private key"
Some materials describe digital signatures as "encrypting with the private key and decrypting with the public key," but this description is not accurate. Signing is an operation separate from encryption. In RSA, signature generation uses a mathematical operation similar to encryption, so explanations comparing signing to encryption became widespread. However, ECDSA and Ed25519, which are used in TLS 1.3, have no encryption capability, and the operation of decrypting with a public key does not even exist for them.
:::
