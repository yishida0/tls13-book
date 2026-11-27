# Certificate Verification in TLS

Now that we have covered the basics of PKI and certificates, on this page we look at how TLS verifies certificates. Figure 1 shows the overall picture.

![Issuing and verifying a certificate chain](./img/8.svg)

*Overview of certificate issuance and verification in TLS*

The verification the client performs falls broadly into two parts.

1. Confirm that the server certificate is a valid certificate issued by a trusted certificate authority
2. Verify the signature in CertificateVerify with the public key in the server certificate, and confirm that the peer is the owner of the server certificate

## Verifying the Server Certificate

The client confirms that the server certificate was issued by a trusted certificate authority by following the [certificate chain](/en/06_pki/ca#certificate-chains) up to the root certificate. Following the certificate chain requires the intermediate certificates and the root certificate in addition to the server certificate.

### Trust Store

The root certificates that serve as starting points of trust are built into the OS or browser in advance. The place where trusted certificates are stored is called a trust store. On major OSes, you can view it in the places listed in Table 1.

| Environment | How to view |
|---|---|
| Windows | Run `certlm.msc` and open "Trusted Root Certification Authorities" → "Certificates" |
| macOS | "System Roots" in the "Keychain Access" app |
| Ubuntu | `/etc/ssl/certs/` |

*Location of the OS trust store*

![Root certificates in Keychain Access on macOS](../../06_pki/img/9.png)

*The macOS trust store ("System Roots" in Keychain Access)*

Which trust store is used depends on the program. Go's `crypto/x509` basically uses the OS trust store, while Python's `requests` usually uses the list of certificate authorities provided by certifi.

### The Server Sends the Intermediate Certificates

There are many intermediate certificates, and they change often, so it is not practical for the client to hold all of them in advance. Therefore, as Figure 3 shows, the server puts the server certificate and the intermediate certificates together in the Certificate message and sends them.

![Verifying the certificate chain and CertificateVerify received in the handshake](./img/10.svg)

*Verifying the certificates and CertificateVerify in the handshake*

### Checks Other Than Signatures

Even if the signatures in the certificate chain verify, the certificate may have expired, or it may have been issued for a host name different from the one being connected to. In addition to verifying signatures, the client checks the items in Table 2.

| Check | What is checked |
|---|---|
| Validity period | Whether each certificate in the certificate chain is within its validity period |
| Issuer name match | Whether the certificate's Issuer matches the parent certificate's Subject |
| Signer's authority | Whether the parent certificate has the authority to issue other certificates |
| Host name | Whether a SAN value matches the host name being connected to |
| Usage | Whether the certificate can be used for TLS server authentication |
| Revocation status | When revocation information is checked, whether the certificate has not been revoked |

*Items the client checks in addition to the chain's signatures*

How revocation status is checked differs by implementation.

## Verifying CertificateVerify

The server signs the handshake up to Certificate with its own private key and sends the signature in the CertificateVerify message. The client verifies the signature with the public key in the server certificate. If verification succeeds, the client knows that the peer holds the private key that matches the public key in the server certificate.

Only when both the server certificate verification and the CertificateVerify verification succeed can the client authenticate the peer as the legitimate server.

## The Starting Point of the Chain of Trust

The starting point of the chain of trust is the trust store managed by the OS or browser. OS and browser developers choose certificate authorities that meet certain criteria and register their root certificates in the trust store. Starting from the certificate authorities that OS and browser developers trust, the client extends trust to intermediate certificate authorities and then to server certificates.

A certificate authority registered in the trust store can, in principle, issue certificates for a wide range of domain names. The client may accept a certificate issued by a certificate authority different from the usual one, as long as certificate chain and host name verification succeed. So if even one of the many certificate authorities issues an illegitimate certificate or has its private key stolen, it could lead to impersonation of sites that have nothing to do with that certificate authority.

Trust in certificate authorities does not rest only on their good faith. Certificate authorities undergo third-party audits of their certificate issuance procedures and private key management. OS and browser vendors may also remove certificate authorities from their trust when serious problems come to light. [Certificate Transparency](/en/09_column/certificate-transparency) has also been introduced as a mechanism that makes illegitimate certificate issuance easier to detect.
