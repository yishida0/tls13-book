# Certificate Authorities and Certificate Chains

## Types and Hierarchy of Certificate Authorities

As Table 1 shows, certificate authorities fall broadly into two types: root certificate authorities and intermediate certificate authorities.

| Type | Overview |
|---|---|
| Root certificate authority | The top-level certificate authority and the starting point of the chain of trust in PKI. It holds a self-signed root certificate and issues certificates to intermediate certificate authorities.<br><br>Examples of root certificates: ISRG Root X1, DigiCert Global Root G2 |
| Intermediate certificate authority | A certificate authority that received its certificate from a root certificate authority or a higher intermediate certificate authority. It issues certificates to lower intermediate certificate authorities and to end entities such as web servers, users, and devices.<br><br>Examples of intermediate certificates: Let's Encrypt Authority X1, Let's Encrypt R10 |

*Types of certificate authorities*

Certificate authorities form a hierarchy. The root certificate authority issues certificates to intermediate certificate authorities, and the intermediate certificate authorities issue certificates to lower intermediate certificate authorities and servers. There are two main reasons why a root certificate authority does not issue server certificates directly and puts an intermediate certificate authority in between.

### Limiting the Impact of a Leaked Private Key

Issuing a certificate requires signing with the certificate authority's private key. If the root certificate authority issued every server certificate directly, its private key would be used for everyday issuance, which raises the risk of a leak.

If the root certificate authority's private key leaks, an attacker can create certificates for any domain name. OSes and browsers have no choice but to stop trusting the leaked root certificate authority, and, as Figure 1 shows, none of the certificates under it can be verified anymore.

![When the root certificate authority issues certificates directly](./img/5.svg)

*When the root certificate authority's private key leaks*

With an intermediate certificate authority in between, the root certificate authority's private key is used only for limited purposes such as issuing intermediate certificates. The root certificate authority can keep its private key in an environment isolated from the network and use it for signing only when needed. Everyday server certificate issuance uses the intermediate certificate authority's private key. Even if an intermediate certificate authority's private key leaks, as Figure 2 shows, the impact is basically limited to the certificates under that intermediate certificate authority.

![When an intermediate certificate authority is in between](./img/6.svg)

*When an intermediate certificate authority's private key leaks*

::: tip The rules require it too
The CA/Browser Forum's [TLS Baseline Requirements §6.1.7](https://cabforum.org/working-groups/server/baseline-requirements/requirements/#617-key-usage-purposes-as-per-x509-v3-key-usage-field) limits the types of certificates that may be signed with a root certificate authority's private key and does not allow a root certificate authority to issue server certificates directly.
:::

### Making It Easier for New Certificate Authorities to Enter

It can take several years for a new organization to be trusted by clients around the world as a root certificate authority. If an existing root certificate authority issues it an intermediate certificate, the new certificate authority can start issuing server certificates before its own root certificate is widely trusted. Let's Encrypt, too, used intermediate certificates signed by IdenTrust's root certificate authority when it launched its service in 2015.

## Certificate Chains

Since the server certificate is signed by an intermediate certificate authority, verifying the server certificate's signature requires the intermediate certificate authority's public key. However, the only thing the client holds as a starting point of trust is the root certificate authority's public key. The intermediate certificate authority's public key is in a certificate signed by the root certificate authority.

With only one level of intermediate certificate authority, certificates fall into the three types in Table 2. Figure 3 shows the flow of issuing the three types of certificates.

| Certificate | Issuer | Issued to | Public key inside |
|---|---|---|---|
| Root certificate | Root certificate authority | The root certificate authority itself (self-signed) | Root certificate authority's public key A |
| Intermediate certificate | Root certificate authority | Intermediate certificate authority | Intermediate certificate authority's public key B |
| Server certificate | Intermediate certificate authority | Server | Server's public key C |

*The three types of certificates*

![The flow of certificate issuance](./img/7.svg)

*Certificate issuance from the root certificate authority down to the server*

Public key B, which pairs with private key B used to sign the server certificate, is in the intermediate certificate, and public key A, which pairs with private key A used to sign the intermediate certificate, is in the root certificate. The public key in each certificate can verify the signature of the certificate one level below. This series of certificates that can be traced back through their issuers is called a certificate chain.

The client verifies by following the certificate chain from the server certificate, in the reverse direction of issuance.

1. Verify the server certificate's signature with public key B in the intermediate certificate
2. Verify the intermediate certificate's signature with public key A in the root certificate
3. The root certificate is a starting point the client trusts in advance, so stop following the chain

As long as the client has the root certificate, it does not need to hold the intermediate certificate authority's public key in advance. By receiving the intermediate certificate and verifying its signature, the client can also trust the intermediate certificate authority's public key.
