# Column: Certificate Transparency

CT (Certificate Transparency) is a mechanism that records the certificates issued by certificate authorities in logs that anyone can view. CT is specified in [RFC 6962](https://datatracker.ietf.org/doc/html/rfc6962) and its revision, [RFC 9162](https://datatracker.ietf.org/doc/html/rfc9162).

## The Problem of Not Noticing Improper Issuance by Certificate Authorities

A certificate authority can issue a certificate for any domain. Put the other way around, if a certificate is issued by mistake or improperly, an attacker can impersonate the server of the domain written in that certificate. Trust in PKI rests on the assumption that certificate authorities behave correctly.

In 2011, an incident broke the assumption that certificate authorities behave correctly. An attacker broke into the servers of DigiNotar, a Dutch certificate authority, and improperly issued 531 certificates, including one for \*.google.com. The attacker then used the improper certificates to carry out man-in-the-middle attacks, mainly against users in Iran. DigiNotar's records contained about 300,000 IP addresses of devices that had received the improper \*.google.com certificate, and more than 99% of them were in Iran. The improper \*.google.com certificate was not discovered until more than a month after it was issued[^prins2011]. Browsers such as Chrome stopped trusting DigiNotar[^adkins2011], and the company went bankrupt in September of the same year[^vasco2011].

The problem was that when a certificate authority issued an improper certificate, neither the domain owner nor the users had any means of noticing. What certificates a certificate authority had issued was invisible from the outside.

## Finding Improper Issuance with CT Logs

With CT, a certificate authority registers every certificate it issues in CT logs. A CT log returns an SCT (Signed Certificate Timestamp) to the certificate authority as proof of registration, and the certificate authority embeds the SCT in the certificate.

CT is a mechanism that makes improper issuance detectable, not one that prevents it. RFC 6962 describes it as follows.

> The logs do not themselves prevent misissue, but they ensure that interested parties (particularly those named in certificates) can detect such misissuance.
>
> Source: [RFC 6962 §1 Informal Introduction](https://datatracker.ietf.org/doc/html/rfc6962#section-1)

A domain owner can search CT logs with a search service such as [crt.sh](https://crt.sh/) and check that there are no certificates they do not recognize. In 2015, Google found in CT logs certificates for google.com that it had not requested. They had been issued by Symantec's certificate authority[^somogyi2015].

## Browsers Making CT Mandatory

A certificate that is not registered in a CT log cannot be found even if the domain owner searches the CT logs. To find improper issuance, every certificate has to be registered in CT logs.

After the improper issuance in 2015, Google required Symantec to make every certificate it issued on or after June 1, 2016 support CT. Google also explained that Symantec certificates that did not support CT might run into problems such as warnings in Google products[^sleevi2015].

Today, Chrome, Safari, and desktop Firefox do not accept certificates issued by public certificate authorities that lack an SCT. Chrome describes this as follows.

> If a connection is attempted in Chrome and no CT information is provided, then the certificate will be rejected as untrusted, and the connection will be blocked.
>
> Source: [Certificate Transparency (Chromium)](https://chromium.googlesource.com/chromium/src/+/main/net/docs/certificate-transparency.md)

Safari also fails the TLS connection if the server's certificate does not satisfy [Apple's CT policy](https://support.apple.com/en-us/103214). Desktop Firefox, starting with version 135, also treats connections with certificates that do not satisfy [Mozilla's CT policy](https://wiki.mozilla.org/SecurityEngineering/Certificate_Transparency) as errors. Almost all certificate authorities that browsers trust embed SCTs in the certificates they issue. This book's client does not verify SCTs, so it also accepts certificates that are not registered in CT logs.

[^prins2011]: J. R. Prins, "DigiNotar Certificate Authority breach: Operation Black Tulip (Interim Report)", Fox-IT, 2011. [Report](https://www.sec.gov/Archives/edgar/data/1044777/000119312511241796/dex992.htm)

[^adkins2011]: H. Adkins, "An update on attempted man-in-the-middle attacks", Google Online Security Blog, 2011. [Blog](https://security.googleblog.com/2011/08/update-on-attempted-man-in-middle.html)

[^vasco2011]: VASCO Data Security, "VASCO reports range of estimated losses related to DigiNotar bankruptcy and related events", Press Release, 2011. [Web](https://onespan.com/about/news/newsvasco-reports-range-estimated-losses-related-diginotar-bankruptcy-and-related-events)

[^somogyi2015]: S. Somogyi, A. Eijdenberg, "Improved Digital Certificate Security", Google Online Security Blog, 2015. [Blog](https://security.googleblog.com/2015/09/improved-digital-certificate-security.html)

[^sleevi2015]: R. Sleevi, "Sustaining Digital Certificate Security", Google Online Security Blog, 2015. [Blog](https://security.googleblog.com/2015/10/sustaining-digital-certificate-security.html)
