import type { DefaultTheme, LocaleConfig } from "vitepress";

export const langs = ["ja", "en", "ko", "zh-cn", "zh-tw"] as const;
type Lang = (typeof langs)[number];
type Text = Record<Lang, string>;

type Page = { link: string; text: Text };
type Group = { text: Text; items: Page[] };

const pages: (Page | Group)[] = [
  {
    link: "/",
    text: { ja: "はじめに", en: "Preface", ko: "머리말", "zh-cn": "前言", "zh-tw": "前言" },
  },
  {
    link: "/01_overview/setup",
    text: { ja: "環境構築", en: "Setup", ko: "개발 환경 구축", "zh-cn": "环境搭建", "zh-tw": "環境建置" },
  },
  {
    text: {
      ja: "第1章 TLS 1.3通信の全体像",
      en: "Chapter 1: Overview of TLS 1.3",
      ko: "제1장 TLS 1.3 통신의 전체 구조",
      "zh-cn": "第1章 TLS 1.3通信概览",
      "zh-tw": "第1章 TLS 1.3通訊概覽",
    },
    items: [
      {
        link: "/01_overview/intro",
        text: { ja: "イントロダクション", en: "Introduction", ko: "소개", "zh-cn": "引言", "zh-tw": "引言" },
      },
      {
        link: "/01_overview/overview",
        text: {
          ja: "TLS 1.3通信の全体像",
          en: "Overview of TLS 1.3 Communication",
          ko: "TLS 1.3 통신의 전체 구조",
          "zh-cn": "TLS 1.3通信概览",
          "zh-tw": "TLS 1.3通訊概覽",
        },
      },
      {
        link: "/01_overview/roadmap",
        text: { ja: "実装の流れ", en: "Implementation Roadmap", ko: "구현 흐름", "zh-cn": "实现流程", "zh-tw": "實作流程" },
      },
    ],
  },
  {
    text: {
      ja: "第2章 TLSレコードの構造",
      en: "Chapter 2: Structure of TLS Records",
      ko: "제2장 TLS 레코드의 구조",
      "zh-cn": "第2章 TLS记录的结构",
      "zh-tw": "第2章 TLS記錄的結構",
    },
    items: [
      {
        link: "/02_record/record",
        text: { ja: "Recordプロトコル", en: "The Record Protocol", ko: "Record 프로토콜", "zh-cn": "Record协议", "zh-tw": "Record協定" },
      },
      {
        link: "/02_record/handshake",
        text: {
          ja: "Handshakeプロトコル",
          en: "The Handshake Protocol",
          ko: "Handshake 프로토콜",
          "zh-cn": "Handshake协议",
          "zh-tw": "Handshake協定",
        },
      },
    ],
  },
  {
    text: {
      ja: "第3章 鍵交換とネゴシエーション",
      en: "Chapter 3: Key Exchange and Negotiation",
      ko: "제3장 키 교환과 협상",
      "zh-cn": "第3章 密钥交换与协商",
      "zh-tw": "第3章 金鑰交換與協商",
    },
    items: [
      {
        link: "/03_kex/hello",
        text: {
          ja: "ClientHelloとServerHelloの役割",
          en: "The Roles of ClientHello and ServerHello",
          ko: "ClientHello와 ServerHello의 역할",
          "zh-cn": "ClientHello与ServerHello的作用",
          "zh-tw": "ClientHello與ServerHello的作用",
        },
      },
      {
        link: "/03_kex/ext",
        text: {
          ja: "Extension（拡張）を実装する",
          en: "Implementing Extensions",
          ko: "Extension(확장) 구현하기",
          "zh-cn": "实现Extension（扩展）",
          "zh-tw": "實作Extension（擴充）",
        },
      },
      {
        link: "/03_kex/dh",
        text: {
          ja: "鍵配送問題と鍵交換",
          en: "The Key Distribution Problem and Key Exchange",
          ko: "키 배송 문제와 키 교환",
          "zh-cn": "密钥分发问题与密钥交换",
          "zh-tw": "金鑰分配問題與金鑰交換",
        },
      },
      {
        link: "/03_kex/send",
        text: { ja: "ClientHelloを送る", en: "Sending ClientHello", ko: "ClientHello 보내기", "zh-cn": "发送ClientHello", "zh-tw": "傳送ClientHello" },
      },
      {
        link: "/03_kex/sh",
        text: {
          ja: "ServerHelloと共有秘密",
          en: "ServerHello and the Shared Secret",
          ko: "ServerHello와 공유 비밀",
          "zh-cn": "ServerHello与共享秘密",
          "zh-tw": "ServerHello與共享秘密",
        },
      },
    ],
  },
  {
    text: { ja: "第4章 鍵導出", en: "Chapter 4: Key Derivation", ko: "제4장 키 유도", "zh-cn": "第4章 密钥派生", "zh-tw": "第4章 金鑰衍生" },
    items: [
      {
        link: "/04_keysched/schedule",
        text: {
          ja: "HKDFとKey Schedule",
          en: "HKDF and the Key Schedule",
          ko: "HKDF와 Key Schedule",
          "zh-cn": "HKDF与Key Schedule",
          "zh-tw": "HKDF與Key Schedule",
        },
      },
      {
        link: "/04_keysched/impl",
        text: {
          ja: "Key Scheduleを実装する",
          en: "Implementing the Key Schedule",
          ko: "Key Schedule 구현하기",
          "zh-cn": "实现Key Schedule",
          "zh-tw": "實作Key Schedule",
        },
      },
    ],
  },
  {
    text: {
      ja: "第5章 共通鍵暗号・AEAD",
      en: "Chapter 5: Symmetric Encryption and AEAD",
      ko: "제5장 대칭키 암호와 AEAD",
      "zh-cn": "第5章 对称加密与AEAD",
      "zh-tw": "第5章 對稱加密與AEAD",
    },
    items: [
      {
        link: "/05_aead/symmetric",
        text: { ja: "共通鍵暗号", en: "Symmetric Encryption", ko: "대칭키 암호", "zh-cn": "对称加密", "zh-tw": "對稱加密" },
      },
      {
        link: "/05_aead/aead",
        text: { ja: "認証付き暗号", en: "Authenticated Encryption", ko: "인증 암호", "zh-cn": "认证加密", "zh-tw": "認證加密" },
      },
      {
        link: "/05_aead/record",
        text: { ja: "暗号化されたレコード", en: "Encrypted Records", ko: "암호화된 레코드", "zh-cn": "加密记录", "zh-tw": "加密記錄" },
      },
      {
        link: "/05_aead/protection",
        text: {
          ja: "レコードの暗号化と復号",
          en: "Encrypting and Decrypting Records",
          ko: "레코드의 암호화와 복호화",
          "zh-cn": "记录的加密与解密",
          "zh-tw": "記錄的加密與解密",
        },
      },
      {
        link: "/05_aead/decrypt",
        text: {
          ja: "暗号化されたレコードからメッセージを取り出す",
          en: "Extracting Messages from Encrypted Records",
          ko: "암호화된 레코드에서 메시지 꺼내기",
          "zh-cn": "从加密记录中取出消息",
          "zh-tw": "從加密記錄中取出訊息",
        },
      },
      {
        link: "/05_aead/handshake",
        text: {
          ja: "ハンドシェイクを状態機械にまとめる",
          en: "Organizing the Handshake as a State Machine",
          ko: "핸드셰이크를 상태 기계로 정리하기",
          "zh-cn": "将握手整理为状态机",
          "zh-tw": "將交握整理為狀態機",
        },
      },
    ],
  },
  {
    text: {
      ja: "第6章 PKI・証明書・デジタル署名",
      en: "Chapter 6: PKI, Certificates, and Digital Signatures",
      ko: "제6장 PKI, 인증서, 디지털 서명",
      "zh-cn": "第6章 PKI、证书与数字签名",
      "zh-tw": "第6章 PKI、憑證與數位簽章",
    },
    items: [
      {
        link: "/06_pki/pki",
        text: {
          ja: "なりすましの対策とPKI",
          en: "Countering Impersonation with PKI",
          ko: "사칭 대책과 PKI",
          "zh-cn": "防范冒充与PKI",
          "zh-tw": "防範冒充與PKI",
        },
      },
      {
        link: "/06_pki/signature",
        text: { ja: "デジタル署名", en: "Digital Signatures", ko: "디지털 서명", "zh-cn": "数字签名", "zh-tw": "數位簽章" },
      },
      {
        link: "/06_pki/x509",
        text: { ja: "X.509証明書", en: "X.509 Certificates", ko: "X.509 인증서", "zh-cn": "X.509证书", "zh-tw": "X.509憑證" },
      },
      {
        link: "/06_pki/ca",
        text: {
          ja: "認証局と証明書チェーン",
          en: "Certificate Authorities and Certificate Chains",
          ko: "인증 기관과 인증서 체인",
          "zh-cn": "证书颁发机构与证书链",
          "zh-tw": "憑證授權單位與憑證鏈",
        },
      },
      {
        link: "/06_pki/chain",
        text: {
          ja: "TLSにおける証明書検証",
          en: "Certificate Verification in TLS",
          ko: "TLS의 인증서 검증",
          "zh-cn": "TLS中的证书验证",
          "zh-tw": "TLS中的憑證驗證",
        },
      },
      {
        link: "/06_pki/verify",
        text: {
          ja: "証明書チェーンの検証を実装する",
          en: "Implementing Certificate Chain Verification",
          ko: "인증서 체인 검증 구현하기",
          "zh-cn": "实现证书链验证",
          "zh-tw": "實作憑證鏈驗證",
        },
      },
      {
        link: "/06_pki/certverify",
        text: {
          ja: "CertificateVerifyの検証を実装する",
          en: "Implementing CertificateVerify Verification",
          ko: "CertificateVerify 검증 구현하기",
          "zh-cn": "实现CertificateVerify验证",
          "zh-tw": "實作CertificateVerify驗證",
        },
      },
    ],
  },
  {
    text: {
      ja: "第7章 TLSクライアントの完成",
      en: "Chapter 7: Completing the TLS Client",
      ko: "제7장 TLS 클라이언트 완성",
      "zh-cn": "第7章 完成TLS客户端",
      "zh-tw": "第7章 完成TLS用戶端",
    },
    items: [
      {
        link: "/07_finish/finished",
        text: { ja: "Finishedを実装する", en: "Implementing Finished", ko: "Finished 구현하기", "zh-cn": "实现Finished", "zh-tw": "實作Finished" },
      },
      {
        link: "/07_finish/https",
        text: {
          ja: "アプリケーションデータを送受信する",
          en: "Sending and Receiving Application Data",
          ko: "애플리케이션 데이터 송수신하기",
          "zh-cn": "收发应用数据",
          "zh-tw": "收發應用資料",
        },
      },
      {
        link: "/07_finish/alert",
        text: { ja: "Alertを実装する", en: "Implementing Alert", ko: "Alert 구현하기", "zh-cn": "实现Alert", "zh-tw": "實作Alert" },
      },
      {
        link: "/07_finish/cleanup",
        text: { ja: "公開APIを整える", en: "Polishing the Public API", ko: "공개 API 정리하기", "zh-cn": "整理公开API", "zh-tw": "整理公開API" },
      },
    ],
  },
  {
    text: { ja: "第8章 おわりに", en: "Chapter 8: Conclusion", ko: "제8장 마치며", "zh-cn": "第8章 结语", "zh-tw": "第8章 結語" },
    items: [
      {
        link: "/08_next/review",
        text: { ja: "次に学ぶこと", en: "What to Learn Next", ko: "다음에 배울 것", "zh-cn": "接下来学什么", "zh-tw": "接下來學什麼" },
      },
    ],
  },
  {
    text: { ja: "コラム", en: "Columns", ko: "칼럼", "zh-cn": "专栏", "zh-tw": "專欄" },
    items: [
      {
        link: "/09_column/forward-secrecy",
        text: { ja: "前方秘匿性", en: "Forward Secrecy", ko: "전방 비밀성", "zh-cn": "前向保密", "zh-tw": "前向保密" },
      },
      {
        link: "/09_column/prng",
        text: {
          ja: "擬似乱数生成器",
          en: "Pseudorandom Number Generators",
          ko: "의사 난수 생성기",
          "zh-cn": "伪随机数生成器",
          "zh-tw": "偽隨機數產生器",
        },
      },
      {
        link: "/09_column/certificate-transparency",
        text: {
          ja: "Certificate Transparency",
          en: "Certificate Transparency",
          ko: "Certificate Transparency",
          "zh-cn": "Certificate Transparency",
          "zh-tw": "Certificate Transparency",
        },
      },
    ],
  },
  {
    text: { ja: "付録", en: "Appendix", ko: "부록", "zh-cn": "附录", "zh-tw": "附錄" },
    items: [
      {
        link: "/references",
        text: { ja: "参考文献", en: "References", ko: "참고 문헌", "zh-cn": "参考文献", "zh-tw": "參考文獻" },
      },
      {
        link: "/changelog",
        text: { ja: "更新履歴", en: "Changelog", ko: "변경 이력", "zh-cn": "更新记录", "zh-tw": "更新紀錄" },
      },
    ],
  },
];

const prefix = (lang: Lang) => (lang === "ja" ? "" : `/${lang}`);

function sidebar(lang: Lang): DefaultTheme.SidebarItem[] {
  return pages.map((p) =>
    "items" in p
      ? {
          text: p.text[lang],
          collapsed: false,
          items: p.items.map((i) => ({ text: i.text[lang], link: prefix(lang) + i.link })),
        }
      : { text: p.text[lang], link: prefix(lang) + (p.link === "/" ? "/" : p.link) },
  );
}

const socialLinks: DefaultTheme.SocialLink[] = [
  { icon: "github", link: "https://github.com/yishida0/tls13-book" },
];

type Ui = {
  label: string;
  htmlLang: string;
  hreflang: string;
  ogLocale: string;
  title: string;
  description: string;
  outline: string;
  prev: string;
  next: string;
  lastUpdated: string;
  langMenuLabel: string;
  darkModeSwitchLabel: string;
  lightModeSwitchTitle: string;
  darkModeSwitchTitle: string;
  sidebarMenuLabel: string;
  returnToTopLabel: string;
};

export const ui: Record<Lang, Ui> = {
  ja: {
    label: "日本語",
    htmlLang: "ja-JP",
    hreflang: "ja",
    ogLocale: "ja_JP",
    title: "作って学ぶTLS 1.3",
    description: "Goでクライアントを実装しながら学ぶ",
    outline: "目次",
    prev: "前のページ",
    next: "次のページ",
    lastUpdated: "最終更新日",
    langMenuLabel: "言語を切り替える",
    darkModeSwitchLabel: "表示テーマ",
    lightModeSwitchTitle: "ライトモードに切り替える",
    darkModeSwitchTitle: "ダークモードに切り替える",
    sidebarMenuLabel: "メニュー",
    returnToTopLabel: "ページの先頭へ",
  },
  en: {
    label: "English",
    htmlLang: "en-US",
    hreflang: "en",
    ogLocale: "en_US",
    title: "Build Your Own TLS 1.3",
    description: "Learn TLS 1.3 by writing a client in Go",
    outline: "On this page",
    prev: "Previous page",
    next: "Next page",
    lastUpdated: "Last updated",
    langMenuLabel: "Change language",
    darkModeSwitchLabel: "Appearance",
    lightModeSwitchTitle: "Switch to light theme",
    darkModeSwitchTitle: "Switch to dark theme",
    sidebarMenuLabel: "Menu",
    returnToTopLabel: "Back to top",
  },
  ko: {
    label: "한국어",
    htmlLang: "ko-KR",
    hreflang: "ko",
    ogLocale: "ko_KR",
    title: "만들며 배우는 TLS 1.3",
    description: "Go로 클라이언트를 구현하며 배우는 TLS 1.3",
    outline: "목차",
    prev: "이전 페이지",
    next: "다음 페이지",
    lastUpdated: "최종 수정일",
    langMenuLabel: "언어 변경",
    darkModeSwitchLabel: "화면 테마",
    lightModeSwitchTitle: "라이트 모드로 전환",
    darkModeSwitchTitle: "다크 모드로 전환",
    sidebarMenuLabel: "메뉴",
    returnToTopLabel: "맨 위로",
  },
  "zh-cn": {
    label: "简体中文",
    htmlLang: "zh-CN",
    hreflang: "zh-CN",
    ogLocale: "zh_CN",
    title: "动手实现TLS 1.3",
    description: "用Go实现客户端来学习TLS 1.3",
    outline: "本页目录",
    prev: "上一页",
    next: "下一页",
    lastUpdated: "最后更新",
    langMenuLabel: "切换语言",
    darkModeSwitchLabel: "外观",
    lightModeSwitchTitle: "切换到浅色模式",
    darkModeSwitchTitle: "切换到深色模式",
    sidebarMenuLabel: "菜单",
    returnToTopLabel: "返回顶部",
  },
  "zh-tw": {
    label: "繁體中文",
    htmlLang: "zh-TW",
    hreflang: "zh-TW",
    ogLocale: "zh_TW",
    title: "動手實作TLS 1.3",
    description: "用Go實作用戶端來學習TLS 1.3",
    outline: "本頁目錄",
    prev: "上一頁",
    next: "下一頁",
    lastUpdated: "最後更新",
    langMenuLabel: "切換語言",
    darkModeSwitchLabel: "外觀",
    lightModeSwitchTitle: "切換到淺色模式",
    darkModeSwitchTitle: "切換到深色模式",
    sidebarMenuLabel: "選單",
    returnToTopLabel: "回到頂部",
  },
};

export function langOf(relativePath: string): Lang {
  const m = relativePath.match(/^(en|ko|zh-cn|zh-tw)\//);
  return m ? (m[1] as Lang) : "ja";
}

export const locales: LocaleConfig<DefaultTheme.Config> = Object.fromEntries(
  langs.map((lang) => {
    const u = ui[lang];
    return [
      lang === "ja" ? "root" : lang,
      {
        label: u.label,
        lang: u.htmlLang,
        ...(lang === "ja" ? {} : { link: `/${lang}/` }),
        title: u.title,
        description: u.description,
        themeConfig: {
          socialLinks,
          sidebar: sidebar(lang),
          outline: { label: u.outline, level: [2, 3] },
          docFooter: { prev: u.prev, next: u.next },
          lastUpdated: { text: u.lastUpdated, formatOptions: { dateStyle: "long" } },
          langMenuLabel: u.langMenuLabel,
          darkModeSwitchLabel: u.darkModeSwitchLabel,
          lightModeSwitchTitle: u.lightModeSwitchTitle,
          darkModeSwitchTitle: u.darkModeSwitchTitle,
          sidebarMenuLabel: u.sidebarMenuLabel,
          returnToTopLabel: u.returnToTopLabel,
        },
      },
    ];
  }),
);
