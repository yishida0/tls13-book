# 소개

## 인터넷의 정체

오늘날에는 컴퓨터뿐 아니라 자동차, 청소기, 세탁기 같은 가전부터 도시와 인프라까지 인터넷에 연결되어 있습니다.

![인터넷에 연결되는 다양한 기기](../../01_overview/img/1.svg)

*인터넷에 연결되는 다양한 기기*

먼저 인터넷의 정체에 대해 알아야 합니다.
인터넷은 어딘가에 실체가 하나 존재하는 것이 아닙니다. 수많은 컴퓨터가 유선이나 무선으로 서로 연결되어 형성되는 거대한 컴퓨터 네트워크의 집합체입니다.

인터넷은 단일 조직이 운영하는 것이 아닙니다. 역할이 다른 다양한 조직이 네트워크를 가지고 모여 서로 연결함으로써 성립합니다.

![인터넷에 참여하는 조직](./img/2.svg)

*인터넷에 참여하는 조직*

::: danger '약 8만 개 조직'에 대한 보충
'약 8만 개 조직'이라는 수는 AS 번호의 할당 수를 바탕으로 하므로, AS 번호를 여러 개 가진 조직이 존재하는 이상 정확하지 않습니다.
:::

## 경로상의 모두를 신뢰할 수 있는 것은 아니다

인터넷에는 다양한 조직이 자유롭게 참여하고 있습니다. 그래서 경로상에 존재하는 모든 조직이나 통신 기기를 신뢰할 수 있다고는 할 수 없습니다.
AS 번호는 개인도 취득할 수 있으므로, 그중에는 악의를 가지고 네트워크를 운영하는 자가 존재할 가능성도 있습니다.

통신 상대까지의 경로에 따라서는 악의적인 자가 운영하는 통신 기기를 거쳐 통신하는 일도 있을 수 있습니다.

![위험이 도사리는 인터넷](../../01_overview/img/3.svg)

*위험이 도사리는 인터넷*

그렇다면 경로상에 신뢰할 수 없는 통신 기기가 존재하면 어떤 일이 일어날까요?

먼저 생각할 수 있는 것이 통신 내용의 도청입니다. 평문으로 통신하는 경우, 경로상의 통신 기기는 그 통신 내용을 그대로 읽을 수 있습니다.
예를 들어 웹사이트에 로그인할 때 입력한 ID나 비밀번호, 신용카드 번호 같은 기밀 정보가 경로상의 통신 기기에 고스란히 노출됩니다.

![제3자에 의한 도청](./img/4.svg)

다음은 통신 내용의 변조입니다. 경로상에 끼어든 공격자는 통신 내용을 읽을 뿐 아니라 고쳐 쓸 수도 있습니다.

![중간자 공격에 의한 변조](./img/5.svg)

그리고 통신 상대의 사칭입니다. 통신 상대가 진짜 서버가 아니라 공격자가 준비한 가짜 서버일 가능성이 있습니다.

설령 통신을 암호화할 수 있고 통신 내용의 변조를 탐지할 수 있다고 해도, 상대가 가짜라면 기밀 정보를 스스로 넘겨주게 됩니다.

![정규 웹사이트를 사칭한 통신](./img/6.svg)

## 스노든 사건

"도청 같은 건 현실에서는 거의 일어나지 않지 않을까?"라고 생각하는 사람도 있을지 모릅니다. 하지만 통신 도청이 대규모로 이루어지고 있었음이 밝혀진 사례가 있습니다. 대표적인 것이 2013년 6월에 밝혀진 스노든 사건입니다.

전 CIA(Central Intelligence Agency: 미국 중앙정보국) 직원이자 당시 NSA(National Security Agency: 미국 국가안보국)의 위탁 기업 직원이었던 에드워드 스노든은 NSA의 기밀 문서를 언론에 제공해, NSA가 대규모 감시 활동을 하고 있었음을 폭로했습니다. 영국의 가디언[^guardian-prism]과 미국의 워싱턴 포스트[^wapo-prism]는 제공된 문서를 바탕으로, NSA가 PRISM이라는 계획 아래 대형 IT 기업 등에서 통신 데이터를 수집하고 있었다고 보도했습니다. 그림 4는 PRISM에 대해 설명한 NSA의 내부 자료입니다.

![PRISM으로 수집하는 기업과 데이터 목록을 보여 주는 NSA의 슬라이드](../../01_overview/img/11.png)

*PRISM의 수집 내용을 설명한 NSA의 내부 자료[^prism-slides]*

또한 같은 해 10월에는 NSA가 Google과 Yahoo!의 데이터 센터 사이를 잇는 회선에서 통신을 감청하고 있었다고 워싱턴 포스트가 보도했습니다[^wapo-muscular].

스노든 사건은 통신 내용이 누군가에게 보일 수 있다는 인식을 널리 퍼뜨리는 계기가 되었습니다. IETF는 2014년에 [RFC 7258](https://datatracker.ietf.org/doc/html/rfc7258)을 발행해 대규모 감시를 공격으로 간주하고, IETF에서 사양을 만들 때 대규모 감시에 대한 대책을 검토하도록 요구했습니다.

스노든 사건은 국가 수준의 특수한 사례이지만, 통신 경로상에서 정보가 엿보일 가능성이 현실에 있음을 보여 주는 대표적인 예입니다. 악의적인 조직만 위험한 것이 아니라, 우리가 신뢰하는 조직이 비밀리에 통신을 감시하는 경우도 있습니다. 그렇기 때문에 TLS에 의한 통신 암호화가 중요합니다.

## TLS란

이렇게 위험한 인터넷에서 안전하게 통신하기 위해 사용되는 것이 TLS(Transport Layer Security)입니다. 최신 버전은 TLS 1.3으로, 2018년에 IETF에 의해 [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446)으로 표준화되었습니다. 2026년 7월에는 그 내용을 수정한 개정판 [RFC 9846](https://datatracker.ietf.org/doc/html/rfc9846)이 발행되어, 현재는 이것이 TLS 1.3의 사양입니다.

RFC 9846에서는 TLS의 목적을 다음과 같이 설명합니다.

> The primary goal of TLS is to provide a secure channel between two communicating peers; the only requirement from the underlying transport is a reliable, in-order data stream.
> <br><br>
>번역) TLS의 주된 목적은 통신하는 두 피어 사이에 안전한 통신로를 제공하는 것이다. 하위 트랜스포트에 요구되는 유일한 요건은 신뢰성이 있고 순서가 보장된 데이터 스트림이라는 것뿐이다.
>
> 출처: [RFC 9846 §1 Introduction](https://datatracker.ietf.org/doc/html/rfc9846#section-1)

RFC 9846은 이 인용에 이어서, 안전한 통신로가 갖춰야 할 성질로 인증(Authentication), 기밀성(Confidentiality), 무결성(Integrity)의 세 가지를 듭니다. 세 가지 성질은 각각 사칭, 도청, 변조에 대응하는 것으로, 네트워크를 완전히 장악한 공격자가 있어도 성립해야 한다고 합니다.

## TLS는 어디에서 동작하는가

TLS는 TCP/IP 모델에서 전송 계층과 애플리케이션 계층의 딱 경계에서 동작합니다. TCP 위에 얹히는 형태로 구현되므로 모델상으로는 애플리케이션 계층의 일부로 취급되는 경우가 많고, 흔히 '레이어 4.5'라고 불리기도 합니다. OSI 참조 모델에는 깔끔하게 대응하지 않지만, 대체로 세션 계층에서 표현 계층(5~6계층)에 해당합니다.

따라서 암호화되는 것은 TLS보다 상위 계층의 메시지뿐입니다. TCP나 IP의 헤더는 평문 그대로 남으므로, 통신 상대의 IP 주소나 포트 번호는 경로상에서 보입니다.

## TLS의 역사

TLS는 SSL의 후속 규격이며, 오늘날에는 TLS가 표준입니다.

SSL은 원래 Netscape사가 개발한 프로토콜로, TLS 1.0 이후에는 IETF가 표준화를 이어받아 RFC로 사양이 공개되어 있습니다. 각 버전의 사양과 현재의 취급은 표 1과 같습니다.

| 버전 | 사양 | 공개 연도 | 현재의 취급 |
| --- | --- | --- | --- |
| SSL 2.0 | (Netscape사의 사양) | 1995 | [RFC 6176](https://datatracker.ietf.org/doc/html/rfc6176)에 의해 사용 금지(2011) |
| SSL 3.0 | [RFC 6101](https://datatracker.ietf.org/doc/html/rfc6101)(역사적 문서로 기록) | 1996 | [RFC 7568](https://datatracker.ietf.org/doc/html/rfc7568)에 의해 폐지(2015) |
| TLS 1.0 | [RFC 2246](https://datatracker.ietf.org/doc/html/rfc2246) | 1999 | [RFC 8996](https://datatracker.ietf.org/doc/html/rfc8996)에 의해 폐지(2021) |
| TLS 1.1 | [RFC 4346](https://datatracker.ietf.org/doc/html/rfc4346) | 2006 | [RFC 8996](https://datatracker.ietf.org/doc/html/rfc8996)에 의해 폐지(2021) |
| TLS 1.2 | [RFC 5246](https://datatracker.ietf.org/doc/html/rfc5246) | 2008 | 현역(사용 가능) |
| TLS 1.3 | [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446), 개정판 [RFC 9846](https://datatracker.ietf.org/doc/html/rfc9846) | 2018, 2026 | 현역(최신판, 권장) |

*SSL/TLS의 각 버전과 현재의 취급*

참고로 SSL 1.0은 설계 단계에서 취약점이 발견되어 일반에 공개되지 않았습니다.

::: tip 'SSL'이라는 명칭에 대해
웹사이트에서 TLS에 의한 암호화 통신을 활성화하는 것을 'SSL 적용', TLS에서 사용하는 서버 인증서를 'SSL 인증서'라고 부르는 경우가 있습니다. SSL 시대의 흔적으로 지금도 널리 쓰이는 명칭이지만, 현재의 웹사이트에서 SSL이 사용되는 일은 거의 없으며, 'SSL'이라고 되어 있어도 실제로는 TLS가 사용된다고 생각해도 문제없습니다.
:::

## 참고 문헌

이 페이지의 그림에 사용한 로고의 출처는 [참고 문헌](/ko/references#소개-그림-한국어판-에-사용한-로고)에 정리했습니다.

[^guardian-prism]: G. Greenwald, E. MacAskill, "NSA Prism program taps in to user data of Apple, Google and others", The Guardian, 2013. [기사](https://www.theguardian.com/world/2013/jun/06/us-tech-giants-nsa-data)

[^wapo-prism]: B. Gellman, L. Poitras, "U.S. intelligence mining data from nine U.S. Internet companies in broad secret program", The Washington Post, 2013. [기사](https://www.washingtonpost.com/investigations/us-intelligence-mining-data-from-nine-us-internet-companies-in-broad-secret-program/2013/06/06/3a0c0da8-cebf-11e2-8845-d970ccb04497_story.html)

[^prism-slides]: National Security Agency, "PRISM/US-984XN Overview", 2013. [Internet Archive](https://archive.org/details/NSA-PRISM-Slides)

[^wapo-muscular]: B. Gellman, A. Soltani, "NSA infiltrates links to Yahoo, Google data centers worldwide, Snowden documents say", The Washington Post, 2013. [기사](https://www.washingtonpost.com/world/national-security/nsa-infiltrates-links-to-yahoo-google-data-centers-worldwide-snowden-documents-say/2013/10/30/e51d661e-4166-11e3-8b74-d89d714ca4dd_story.html)
