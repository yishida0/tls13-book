# 專欄：Certificate Transparency

CT（Certificate Transparency：憑證透明度）是將憑證授權單位簽發的憑證，記錄到任何人都能查看的日誌中的機制。CT的規格是[RFC 6962](https://datatracker.ietf.org/doc/html/rfc6962)及其修訂版[RFC 9162](https://datatracker.ietf.org/doc/html/rfc9162)。

## 無法察覺憑證授權單位不當簽發的問題

憑證授權單位可以為任意網域簽發憑證。反過來說，如果憑證遭到誤發或不當簽發，攻擊者就能冒充該憑證上所寫網域的伺服器。PKI的信任，建立在憑證授權單位會正確行事的前提之上。

2011年發生了一起打破憑證授權單位會正確行事這個前提的事件。攻擊者入侵荷蘭憑證授權單位DigiNotar的伺服器，不當簽發了包含\*.google.com在內的531張憑證。攻擊者更利用不當的憑證，主要對伊朗的使用者發動中間人攻擊。DigiNotar的紀錄中留有約30萬筆收到\*.google.com不當憑證的終端IP位址，其中99%以上來自伊朗。\*.google.com的不當憑證是在簽發一個多月之後才被發現的[^prins2011]。Chrome等瀏覽器不再信任DigiNotar[^adkins2011]，該公司在同年9月破產[^vasco2011]。

問題在於，即使憑證授權單位簽發了不當的憑證，網域的擁有者和使用者都沒有察覺的手段。憑證授權單位簽發了哪些憑證，從外部是看不到的。

## 以CT日誌找出不當簽發

在CT中，憑證授權單位會將簽發的所有憑證登錄到CT日誌。CT日誌會將SCT（Signed Certificate Timestamp：簽章時間戳記）作為登錄的證據回傳給憑證授權單位，憑證授權單位再將SCT嵌入憑證中。

CT不是防止不當簽發的機制，而是讓不當簽發能被發現的機制。RFC 6962的說明如下。

> The logs do not themselves prevent misissue, but they ensure that interested parties (particularly those named in certificates) can detect such misissuance.
> <br><br>
> 譯）日誌本身並不防止不當簽發，但能讓利害關係人（尤其是名字出現在憑證上的人）發現不當簽發。
>
> 來源：[RFC 6962 §1 Informal Introduction](https://datatracker.ietf.org/doc/html/rfc6962#section-1)

網域的擁有者可以用[crt.sh](https://crt.sh/)這類搜尋服務查詢CT日誌，確認是否有自己不知情的憑證。2015年，Google在CT日誌中發現了並非由自家委託簽發的google.com憑證。簽發者是Symantec的憑證授權單位[^somogyi2015]。

## 瀏覽器將CT列為必要條件

未登錄到CT日誌的憑證，即使網域的擁有者查詢CT日誌也找不到。要找出不當簽發，必須讓所有憑證都登錄到CT日誌。

Google在2015年的不當簽發之後，要求Symantec讓2016年6月1日以後簽發的所有憑證都支援CT。同時，Google也說明，對於不支援CT的Symantec憑證，Google的產品可能會出現警告等問題[^sleevi2015]。

目前，Chrome、Safari與桌面版Firefox，對於公開憑證授權單位簽發的憑證，不接受沒有SCT的憑證。Chrome的說明如下。

> If a connection is attempted in Chrome and no CT information is provided, then the certificate will be rejected as untrusted, and the connection will be blocked.
> <br><br>
> 譯）在Chrome中嘗試連線時，如果沒有CT的資訊，憑證就會被視為不可信而遭到拒絕，連線也會被阻擋。
>
> 來源：[Certificate Transparency（Chromium）](https://chromium.googlesource.com/chromium/src/+/main/net/docs/certificate-transparency.md)

Safari也會在伺服器的憑證不符合[Apple的CT政策](https://support.apple.com/en-us/103214)時，讓TLS連線失敗。桌面版Firefox也從版本135起，將使用不符合[Mozilla的CT政策](https://wiki.mozilla.org/SecurityEngineering/Certificate_Transparency)的憑證的連線視為錯誤。瀏覽器信任的憑證授權單位幾乎全都會在簽發的憑證中嵌入SCT。本書的用戶端不驗證SCT，因此也會接受未登錄到CT日誌的憑證。

[^prins2011]: J. R. Prins, "DigiNotar Certificate Authority breach: Operation Black Tulip (Interim Report)", Fox-IT, 2011. [Report](https://www.sec.gov/Archives/edgar/data/1044777/000119312511241796/dex992.htm)

[^adkins2011]: H. Adkins, "An update on attempted man-in-the-middle attacks", Google Online Security Blog, 2011. [Blog](https://security.googleblog.com/2011/08/update-on-attempted-man-in-middle.html)

[^vasco2011]: VASCO Data Security, "VASCO reports range of estimated losses related to DigiNotar bankruptcy and related events", Press Release, 2011. [Web](https://onespan.com/about/news/newsvasco-reports-range-estimated-losses-related-diginotar-bankruptcy-and-related-events)

[^somogyi2015]: S. Somogyi, A. Eijdenberg, "Improved Digital Certificate Security", Google Online Security Blog, 2015. [Blog](https://security.googleblog.com/2015/09/improved-digital-certificate-security.html)

[^sleevi2015]: R. Sleevi, "Sustaining Digital Certificate Security", Google Online Security Blog, 2015. [Blog](https://security.googleblog.com/2015/10/sustaining-digital-certificate-security.html)
