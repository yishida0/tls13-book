# Countering Impersonation with PKI

## The Problem of Impersonation

So far, we can encrypt communication and also detect tampering.
However, one problem still remains: whether the party we shared a key with is "the real peer."

![Impersonation](./img/1.svg)

*An example of performing key exchange with an impersonator*

Key exchange succeeds no matter who the other party is. If we perform key exchange with an attacker impersonating the real peer, the attacker can read everything, even though the communication is encrypted.
Encryption and tamper detection alone cannot detect this kind of impersonation.

In this chapter, we explain PKI and certificate verification, the mechanisms that counter impersonation, and in the second half of the chapter we implement the verification.
Implementing them requires many concepts, so the first half focuses on explaining how they work. PKI and certificate verification are an important part of understanding TLS.

## Passing Trust Along

PKI is hard to understand when explained directly, so let's first think about a real-world example.

Consider a store clerk selling alcohol who needs to check whether a buyer has reached the legal drinking age. How would the clerk check the buyer's age?
Asking the buyer's age does not guarantee an honest answer. A piece of paper that says "I am old enough to buy alcohol" would not be convincing on its own either. Both are merely the buyer's own claims.

So how can the clerk check the buyer's age without relying on the buyer's claim?

Usually, the clerk asks for an official ID such as a driver's license. The clerk checks the date of birth and photo on the ID and decides whether to sell the alcohol.

However, a paper written by the buyer and an ID are the same in that both contain information about age. Why, then, can we trust the information on an ID?

Because the ID is issued by a trustworthy organization such as a government. The issuer confirms the person's information through a set procedure before issuing the ID. The clerk does not simply trust the buyer's claim; the clerk trusts information that the issuer has confirmed. In other words, without looking up the buyer's date of birth personally, the clerk can confirm the buyer's age by relying on the guarantee of a trusted third party.

However, one question remains here. How can the clerk tell that the ID presented was really issued by that issuer? It might be a well-made fake. Certainly, IDs have anti-counterfeiting features such as holograms. But the clerk does not understand those features in detail, nor has the clerk checked how hard they are to forge. Why, then, does the clerk consider those features trustworthy?

Because the issuer of the ID can be expected to have the IDs made by a trustworthy manufacturer and to make sure they have proper anti-counterfeiting features. The clerk does not know the manufacturer directly. But if the manufacturer was chosen by an issuer the clerk trusts, the clerk can expect that it has taken proper measures against counterfeiting.

In other words, the clerk trusts the issuer and, indirectly, also trusts the manufacturer the issuer trusts and the features that manufacturer made.

This idea of extending trust from an organization to the parties that organization trusts is called a "chain of trust."
On the Internet, trust is established in a very similar way. Starting from a trusted third party, the binding between a public key and its owner is guaranteed, and that guarantee can be verified.

PKI is the foundation for this.

## PKI (Public Key Infrastructure)

PKI (Public Key Infrastructure) is the whole system that guarantees the binding between a public key and its owner and lets us use public keys safely. A trusted third party guarantees the binding between a public key and its owner, or identifying information such as a domain name.

Figure 2 shows the overall picture of PKI. The certificate authority at the top of the figure is the trusted third party. We explain the terms and mechanisms one by one.

![The parties in PKI and their interactions](./img/2.svg)

*The parties in PKI and their interactions*

### Certificate Authority (CA)

A certificate authority (CA: Certification Authority) is an organization that issues digital certificates and signs them to guarantee the binding between the name and the public key in the certificate.

There are public certificate authorities such as Let's Encrypt and DigiCert, which pass reviews by OS and browser vendors and are widely trusted, and private certificate authorities, which organizations set up themselves for limited use. This book deals with public certificate authorities.

### Digital Certificate

A digital certificate is data that binds identifying information such as a domain name to a public key and is signed by a certificate authority. Because it carries a signature, changing its contents makes signature verification fail. This lets us confirm the binding between the information and the public key that the certificate authority guaranteed.

There are several formats, but the one commonly used on the Internet is based on X.509, an international standard from ITU-T. We explain what data a certificate contains in detail on the [X.509 Certificates](/en/06_pki/x509) page.

This chapter deals with certificates that a certificate authority issues to servers. These are called server certificates.

## From Certificate Issuance to Verification

In PKI, the certificate authority issues a certificate to the server, and the client verifies the certificate. Both issuance and verification use digital signatures. A digital signature is data that only the holder of a private key can create and that anyone can verify with the matching public key. Figure 3 shows the process from issuance to verification in a simple setup with only one level of certificate authority.

![The flow in which the certificate authority issues a certificate to the server, and the client verifies the signatures in the Certificate and CertificateVerify messages the server sent in the TLS handshake](./img/12.svg)

*From certificate issuance to verification*

### Issuing a Certificate

The server sends its domain name and public key to the certificate authority and applies for a certificate. The certificate authority confirms, among other things, that the applicant has the authority to control the domain name, then signs data that binds the domain name to the public key with its own private key, and issues it as a certificate. What the certificate authority checks depends on the [type of certificate](/en/06_pki/x509#types-of-certificates).

### Verification Using the Certificate

In the TLS handshake, the server sends its certificate in the Certificate message. The server also signs the handshake so far with its own private key and sends the signature in the CertificateVerify message. The client verifies the following two signatures.

1. The client verifies the certificate authority's signature on the certificate with the certificate authority's public key, which it already holds. If verification succeeds, the client knows that the certificate authority guarantees the binding between the domain name and the public key in the certificate.
2. The client verifies the signature in CertificateVerify with the public key in the certificate. If verification succeeds, the client knows that the peer holds the private key that matches that public key.

What the client trusts is the certificate authority, not the server. Even for a server it connects to for the first time, the client can authenticate the peer by using a certificate issued by a certificate authority it trusts.

In real TLS, certificate authorities may be split into multiple levels. Also, the client checks not only signatures but also the certificate's validity period, whether it matches the host name being connected to, and so on, to make sure it is talking to the intended server.
