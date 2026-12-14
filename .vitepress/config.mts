import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { defineConfig } from "vitepress";
import { withMermaid } from "vitepress-plugin-mermaid";
import footnote from "markdown-it-footnote";
import { inlineSvg } from "./inlineSvg.ts";
import { langOf, langs, locales, ui } from "./i18n.ts";

const siteUrl = "https://tls13-book.doteyaki.dev";

const slugify = (str: string) =>
  str
    .normalize("NFKC")
    .replace(/[\u0000-\u001f]/g, "")
    .replace(/[\s~`!@#$%^&*()\-_+=[\]{}|\\;:"'“”‘’<>,.?/]+/g, "-")
    .replace(/-{2,}/g, "-")
    .replace(/^-+|-+$/g, "")
    .replace(/^(\d)/, "_$1")
    .toLowerCase();

function excerpt(file: string, maxLength = 120) {
  const blocks = readFileSync(file, "utf-8")
    .replace(/^---\n[\s\S]*?\n---\n/, "")
    .split(/\n\s*\n/)
    .map((p) => p.trim());
  const isProse = (p?: string) =>
    !!p && !/^(#|!|:::|\||>|```|<|\*|-|\d+\.|\[\^|\$\$)/.test(p);
  const first = blocks.findIndex(isProse);
  if (first < 0) return "";
  const paragraphs = isProse(blocks[first + 1])
    ? blocks.slice(first, first + 2)
    : [blocks[first]];
  const text = paragraphs
    .join("\n")
    .replace(/!\[[^\]]*\]\([^)]*\)/g, "")
    .replace(/\[\^[^\]]+\]/g, "")
    .replace(/\[([^\]]+)\]\([^)]*\)/g, "$1")
    .replace(/`([^`]+)`/g, "$1")
    .replace(/<[^>]+>/g, "")
    .replace(/\s*\n\s*/g, "");
  if (text.length <= maxLength) return text;
  const cut = text.slice(0, maxLength);
  const end = Math.max(...[...cut.matchAll(/[。．.！？!?](?=\s|$)|[。！？]/g)].map((m) => m.index ?? -1), -1);
  return end > 0 ? cut.slice(0, end + 1) : `${cut.slice(0, maxLength - 1)}…`;
}

export default withMermaid(
  defineConfig({
    srcDir: "./docs",
    lang: "ja-JP",
    title: "作って学ぶTLS 1.3",
    description: "Goでクライアントを実装しながら学ぶ",
    cleanUrls: true,
    lastUpdated: true,

    sitemap: {
      hostname: `${siteUrl}/`,
    },

    head: [
      ["link", { rel: "icon", href: "/favicon.ico", sizes: "48x48" }],
      ["link", { rel: "icon", href: "/favicon.svg", type: "image/svg+xml" }],
      ["link", { rel: "apple-touch-icon", href: "/apple-touch-icon.png" }],
      ["meta", { property: "og:type", content: "website" }],
      ["meta", { property: "og:image", content: `${siteUrl}/apple-touch-icon.png` }],
      ["meta", { name: "twitter:card", content: "summary" }],
      ["meta", { name: "robots", content: "index, follow" }],
    ],

    transformPageData(pageData, { siteConfig }) {
      const lang = langOf(pageData.relativePath);
      const path = pageData.relativePath
        .replace(/(^|\/)index\.md$/, "$1")
        .replace(/\.md$/, "");
      pageData.description ||= excerpt(join(siteConfig.srcDir, pageData.relativePath));
      pageData.frontmatter.head ??= [];
      pageData.frontmatter.head.push(
        ["meta", { property: "og:title", content: pageData.title || siteConfig.site.title }],
        ["meta", { property: "og:description", content: pageData.description || siteConfig.site.description }],
        ["meta", { property: "og:url", content: `${siteUrl}/${path}` }],
        ["meta", { property: "og:site_name", content: ui[lang].title }],
        ["meta", { property: "og:locale", content: ui[lang].ogLocale }],
        ["link", { rel: "canonical", href: `${siteUrl}/${path}` }],
      );
      const dirOf = (l: string) => (l === "ja" ? "" : `${l}/`);
      const strip = (s: string) => s.slice(dirOf(lang).length);
      const alternates = langs.filter((l) =>
        existsSync(join(siteConfig.srcDir, dirOf(l) + strip(pageData.relativePath))),
      );
      if (alternates.length < 2) return;
      const urlOf = (l: string) => `${siteUrl}/${dirOf(l)}${strip(path)}`;
      for (const l of alternates) {
        pageData.frontmatter.head.push(["link", { rel: "alternate", hreflang: ui[l].hreflang, href: urlOf(l) }]);
      }
      pageData.frontmatter.head.push(["link", { rel: "alternate", hreflang: "x-default", href: urlOf("ja") }]);
    },

    mermaid: {
      flowchart: { wrappingWidth: 400 },
    },

    vite: {
      optimizeDeps: {
        include: ["mermaid"],
      },
    },

    markdown: {
      theme: { light: "light-plus", dark: "material-theme-darker" },
      math: true,
      anchor: { slugify },
      config: (md) => {
        md.use(footnote);
        md.use(inlineSvg);
      },
    },

    themeConfig: {
      search: {
        provider: "local",
      },
    },

    locales,
  }),
);
