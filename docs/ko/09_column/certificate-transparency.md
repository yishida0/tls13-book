# 칼럼: Certificate Transparency

CT(Certificate Transparency: 인증서 투명성)는 인증 기관이 발급한 인증서를 누구나 볼 수 있는 로그에 기록하는 구조입니다. CT의 사양은 [RFC 6962](https://datatracker.ietf.org/doc/html/rfc6962)와 그 개정판인 [RFC 9162](https://datatracker.ietf.org/doc/html/rfc9162)입니다.

## 인증 기관의 부정한 발급을 알아챌 수 없는 문제

인증 기관은 임의의 도메인의 인증서를 발급할 수 있습니다. 바꿔 말하면, 인증서가 실수로 또는 부정하게 발급되면, 공격자는 그 인증서에 적힌 도메인의 서버를 사칭할 수 있습니다. PKI의 신뢰는 인증 기관이 올바르게 행동한다는 전제 위에 성립합니다.

2011년에는 인증 기관이 올바르게 행동한다는 전제가 무너지는 사건이 일어났습니다. 공격자는 네덜란드의 인증 기관 DigiNotar의 서버에 침입해, \*.google.com을 포함한 531장의 인증서를 부정하게 발급했습니다. 나아가 부정한 인증서를 사용해 주로 이란의 이용자에게 중간자 공격을 걸었습니다. DigiNotar의 기록에는 \*.google.com의 부정한 인증서를 받은 단말의 IP 주소가 약 30만 건 남아 있었고, 그중 99% 이상이 이란의 것이었습니다. \*.google.com의 부정한 인증서가 발견된 것은 발급으로부터 1개월 이상 지난 뒤였습니다[^prins2011]. Chrome 등의 브라우저가 DigiNotar를 신뢰하지 않게 되었고[^adkins2011], 이 회사는 같은 해 9월에 파산했습니다[^vasco2011].

문제는 인증 기관이 부정한 인증서를 발급하더라도, 도메인 소유자도 이용자도 알아챌 수단이 없었다는 것입니다. 인증 기관이 어떤 인증서를 발급했는지는 밖에서 보이지 않았습니다.

## CT 로그로 부정한 발급을 찾아낸다

CT에서는 인증 기관이 발급하는 인증서를 모두 CT 로그에 등록합니다. CT 로그는 등록의 증거로 SCT(Signed Certificate Timestamp: 서명된 타임스탬프)를 인증 기관에 돌려주고, 인증 기관은 SCT를 인증서에 삽입합니다.

CT는 부정한 발급을 막는 것이 아니라, 찾아낼 수 있게 하는 구조입니다. RFC 6962의 설명은 다음과 같습니다.

> The logs do not themselves prevent misissue, but they ensure that interested parties (particularly those named in certificates) can detect such misissuance.
> <br><br>
> 번역) 로그 자체는 부정한 발급을 막지 않지만, 이해관계자(특히 인증서에 이름이 실린 자)가 부정한 발급을 찾아낼 수 있도록 한다.
>
> 출처: [RFC 6962 §1 Informal Introduction](https://datatracker.ietf.org/doc/html/rfc6962#section-1)

도메인 소유자는 [crt.sh](https://crt.sh/) 같은 검색 서비스로 CT 로그를 조사해, 기억에 없는 인증서가 없는지 확인할 수 있습니다. 2015년에는 Google이 자사가 의뢰하지 않은 google.com의 인증서를 CT 로그에서 찾아냈습니다. 발급한 것은 Symantec의 인증 기관이었습니다[^somogyi2015].

## 브라우저에 의한 CT 의무화

CT 로그에 등록되지 않은 인증서는 도메인 소유자가 CT 로그를 조사해도 발견되지 않습니다. 부정한 발급을 찾아내려면 모든 인증서를 CT 로그에 등록하게 해야 합니다.

Google은 2015년의 부정한 발급 이후, Symantec에 2016년 6월 1일 이후 발급하는 모든 인증서를 CT에 대응시키도록 요구했습니다. 아울러 CT에 대응하지 않은 Symantec의 인증서에 대해서는 Google 제품에서 경고가 나오는 등의 문제가 생길 수 있다고 설명했습니다[^sleevi2015].

현재 Chrome과 Safari, 데스크톱판 Firefox는 공개 인증 기관이 발급한 인증서 중 SCT가 없는 것을 받아들이지 않습니다. Chrome의 설명은 다음과 같습니다.

> If a connection is attempted in Chrome and no CT information is provided, then the certificate will be rejected as untrusted, and the connection will be blocked.
> <br><br>
> 번역) Chrome에서 연결하려고 할 때 CT 정보가 없으면, 인증서는 신뢰할 수 없는 것으로 거부되고 연결은 차단된다.
>
> 출처: [Certificate Transparency(Chromium)](https://chromium.googlesource.com/chromium/src/+/main/net/docs/certificate-transparency.md)

Safari도 서버의 인증서가 [Apple의 CT 정책](https://support.apple.com/en-us/103214)을 충족하지 않으면 TLS 연결에 실패합니다. 데스크톱판 Firefox도 버전 135부터 [Mozilla의 CT 정책](https://wiki.mozilla.org/SecurityEngineering/Certificate_Transparency)을 충족하지 않는 인증서로의 연결을 오류로 처리합니다. 브라우저가 신뢰하는 인증 기관의 거의 전부는 발급하는 인증서에 SCT를 삽입하고 있습니다. 이 책의 클라이언트는 SCT를 검증하지 않으므로, CT 로그에 등록되지 않은 인증서도 받아들입니다.

[^prins2011]: J. R. Prins, "DigiNotar Certificate Authority breach: Operation Black Tulip (Interim Report)", Fox-IT, 2011. [Report](https://www.sec.gov/Archives/edgar/data/1044777/000119312511241796/dex992.htm)

[^adkins2011]: H. Adkins, "An update on attempted man-in-the-middle attacks", Google Online Security Blog, 2011. [Blog](https://security.googleblog.com/2011/08/update-on-attempted-man-in-middle.html)

[^vasco2011]: VASCO Data Security, "VASCO reports range of estimated losses related to DigiNotar bankruptcy and related events", Press Release, 2011. [Web](https://onespan.com/about/news/newsvasco-reports-range-estimated-losses-related-diginotar-bankruptcy-and-related-events)

[^somogyi2015]: S. Somogyi, A. Eijdenberg, "Improved Digital Certificate Security", Google Online Security Blog, 2015. [Blog](https://security.googleblog.com/2015/09/improved-digital-certificate-security.html)

[^sleevi2015]: R. Sleevi, "Sustaining Digital Certificate Security", Google Online Security Blog, 2015. [Blog](https://security.googleblog.com/2015/10/sustaining-digital-certificate-security.html)
