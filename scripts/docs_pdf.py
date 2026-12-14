"""The Persian documents as PDF, for the evaluation file (AFTA) and the release.

Each Markdown document under DOCS becomes a right-to-left A4 PDF in Vazirmatn, with a cover,
linked contents, bookmarks, running logo and page numbers. The Markdown stays the source.

    uv run --no-project --with-requirements scripts/requirements-docs.txt python -I scripts/docs_pdf.py

WeasyPrint uses Pango for Persian shaping. On Ubuntu install libpango-1.0-0, libpangoft2-1.0-0,
libharfbuzz-subset0 and fonts-dejavu first. Output defaults to dist/docs; use --out to override.

The font comes from front/node_modules/@fontsource/vazirmatn, or from the same package fetched
with npm pack when the front end is not installed.
"""
from __future__ import annotations

import argparse
import base64
import html
import re
import subprocess
import sys
import tarfile
import tempfile
from datetime import date
from pathlib import Path
from urllib.parse import unquote, urlsplit

import markdown
from persiantools.jdatetime import JalaliDate
from pypdf import PdfReader
from weasyprint import HTML
from weasyprint.text.fonts import FontConfiguration
from weasyprint.urls import URLFetcher

ROOT = Path(__file__).resolve().parent.parent
PRODUCT = "NGCorion"
ASSETS = ROOT / "docs/assets"
BRAND = "#0130a6"
INK = "#0b2470"
FONT_PACKAGE = "@fontsource/vazirmatn@5.3.0"  # the version front/package.json uses
FONT_FILES = tuple(f"vazirmatn-{subset}-{weight}-normal.woff2"
                   for subset in ("arabic", "latin") for weight in (400, 700))
PDF_LINK_SCHEME = "ngcorion-pdf:"

# source, PDF name, document id (NGC-INT-*: introduction and training, the rest: the evaluation file).
DOCS = [
    ("docs/fa/USER_GUIDE.md", "NGCorion-User-Guide-fa.pdf", "NGC-AGD-OPE-U"),
    ("docs/fa/ADMIN_GUIDE.md", "NGCorion-Admin-Guide-fa.pdf", "NGC-AGD-PRE-OPE"),
    ("docs/fa/ARCHITECTURE.md", "NGCorion-Security-Architecture-fa.pdf", "NGC-ADV-ARC"),
    ("docs/SECURITY_TARGET.md", "NGCorion-Security-Target-fa.pdf", "NGC-ASE-ST"),
    ("docs/fa/PRODUCT_OVERVIEW.md", "NGCorion-Product-Overview-fa.pdf", "NGC-INT-OVR"),
    ("docs/fa/TRAINING_GUIDE.md", "NGCorion-Training-Course-fa.pdf", "NGC-INT-TRN"),
    ("docs/fa/CHANGES_2.5_TO_2.9.md", "NGCorion-Changes-2.5-to-2.9-fa.pdf", "NGC-INT-CHG"),
]


def data_uri(name: str) -> str:
    f = ASSETS / name
    kind = "png" if f.suffix == ".png" else "jpeg"
    return f"data:image/{kind};base64," + base64.b64encode(f.read_bytes()).decode()


def kind_of(doc_id: str) -> str:
    return "مستندات معرفی و آموزش" if doc_id.startswith("NGC-INT") else "مستندات ارزیابی امنیتی (معیار مشترک / افتا)"


def product_version() -> str:
    text = (ROOT / "app/core/config.py").read_text(encoding="utf-8")
    m = re.search(r'^\s*VERSION:\s*str\s*=\s*"([^"\n]+)"', text, re.M)
    if not m:
        raise ValueError("VERSION is missing from app/core/config.py")
    return m.group(1)


def load_fonts() -> dict[str, bytes]:
    local = ROOT / "front/node_modules/@fontsource/vazirmatn/files"
    if all((local / name).is_file() for name in FONT_FILES):
        return {name: (local / name).read_bytes() for name in FONT_FILES}
    with tempfile.TemporaryDirectory(prefix="vazirmatn-") as work:
        subprocess.run(["npm", "pack", FONT_PACKAGE, "--silent", "--pack-destination", work],
                       check=True)
        with tarfile.open(next(Path(work).glob("*.tgz"))) as tar:
            fonts = {}
            for name in FONT_FILES:
                member = tar.getmember(f"package/files/{name}")
                if not member.isfile() or not 0 < member.size <= 128 * 1024:
                    raise ValueError(f"Invalid font in {FONT_PACKAGE}: {name}")
                with tar.extractfile(member) as font:
                    fonts[name] = font.read()
            return fonts


def font_css() -> str:
    # Separate family aliases allow Pango to fall back by character between font subsets.
    rules = []
    for name, font in load_fonts().items():
        _, subset, weight, _ = name.split("-")
        data = base64.b64encode(font).decode()
        rules.append(f'@font-face{{font-family:"Vazirmatn {subset}";font-weight:{weight};font-style:normal;'
                     f'src:url(data:font/woff2;base64,{data}) format("woff2");}}')
    return "\n".join(rules)


CSS = """
@page {
  size: A4; margin: 22mm 18mm 20mm;
  @top-right { content: element(page-header); }
  @top-left { content: element(page-kind); }
  @bottom-right { content: element(page-title); }
  @bottom-left {
    content: var(--footer-id) " · " counter(page) " / " counter(pages);
    font: 7.5pt "Vazirmatn latin", sans-serif; color: #52606d; direction: ltr;
  }
}
html { direction: rtl; }
body { font-family: "Vazirmatn latin", "Vazirmatn arabic", "DejaVu Sans", sans-serif;
       font-size: 10.5pt; line-height: 1.85; color: #1f2933; text-align: justify; }
.page-header { position: running(page-header); }
.page-header img { height: 6.5mm; vertical-align: middle; }
.page-kind, .page-title { font-size: 7.5pt; color: #52606d; }
.page-kind { position: running(page-kind); }
.page-title { position: running(page-title); }
h1, h2, h3, h4 { color: {INK}; line-height: 1.5; text-align: right; break-after: avoid; }
h2 { font-size: 15pt; margin: 22pt 0 8pt; padding-bottom: 4pt; border-bottom: 1.5pt solid {INK}; }
main h2 { break-before: page; }
h3 { font-size: 12.5pt; margin: 16pt 0 6pt; }
h4 { font-size: 11pt; margin: 12pt 0 4pt; }
p, li { orphans: 3; widows: 3; }
ul, ol { padding-right: 18pt; }
a { color: {INK}; text-decoration: none; }
code { font-family: "DejaVu Sans Mono", "Vazirmatn arabic", monospace; font-size: 8.8pt;
       direction: ltr; unicode-bidi: isolate; overflow-wrap: anywhere; background: #f1f4f8; }
pre { direction: ltr; text-align: left; background: #f1f4f8; border: 0.6pt solid #d5dde8; border-radius: 3pt;
      padding: 7pt 9pt; white-space: pre-wrap; overflow-wrap: anywhere; break-inside: avoid; }
pre code { background: none; font-size: 8.5pt; }
table { width: 100%; border-collapse: collapse; margin: 8pt 0; font-size: 9.5pt; }
tr { break-inside: avoid; }
th, td { border: 0.6pt solid #c9d3df; padding: 4pt 6pt; text-align: right; vertical-align: top;
         overflow-wrap: anywhere; }
th { background: #e8eef5; color: {INK}; }
blockquote { margin: 8pt 0; padding: 6pt 10pt; border-right: 3pt solid {INK}; background: #f5f8fb; }
hr { border: none; border-top: 0.6pt solid #d5dde8; margin: 14pt 0; }

.cover { break-after: page; }
.cover .brand { display: flex; justify-content: space-between; align-items: center; margin: 16mm 0 28mm; }
.cover .brand .logo { height: 26mm; }
.cover .brand .symbol { height: 36mm; width: 36mm; border-radius: 7mm; }
.cover .band { border-top: 4pt solid {BRAND}; padding-top: 18pt; }
.cover h1 { font-size: 24pt; margin: 0 0 10pt; }
.cover .kind { font-size: 12pt; color: #52606d; }
.cover table { width: 68%; margin: 18mm 0 12mm; font-size: 10pt; }
.cover th { width: 34%; }
.cover .note { font-size: 8.5pt; color: #52606d; }
nav.toc { break-after: page; }
nav.toc ul { list-style: none; padding-right: 0; }
nav.toc ul ul { padding-right: 14pt; }
nav.toc li { margin: 2pt 0; break-inside: avoid; }
nav.toc .toc > ul > li { font-weight: 700; margin-top: 6pt; }
nav.toc ul ul li { font-weight: 400; }
""".replace("{INK}", INK).replace("{BRAND}", BRAND)


def render(source: Path, pdf_names: dict[Path, str], doc_id: str, version: str, fonts: str) -> tuple[str, str]:
    text = source.read_text(encoding="utf-8")
    m = re.search(r"^# (.+)$", text, re.M)
    title = m.group(1).strip() if m else source.stem
    if m:
        text = text[:m.start()] + text[m.end():]  # the title is on the cover

    md = markdown.Markdown(extensions=["tables", "fenced_code", "toc", "sane_lists", "attr_list"],
                           extension_configs={"toc": {"toc_depth": "2-3", "permalink": False}})

    def link(match: re.Match[str]) -> str:
        href = html.unescape(match[1])
        url = urlsplit(href)
        if href.startswith("#") or url.scheme in ("https", "http", "mailto"):
            return match[0]
        if not url.scheme and not url.netloc and url.path:
            pdf = pdf_names.get((source.parent / unquote(url.path)).resolve())
            if pdf:
                return f' href="{PDF_LINK_SCHEME}{pdf}"'
        return ""

    body = re.sub(r' href="([^"]*)"', link, md.convert(text))
    title_html = html.escape(title)
    today = date.today()
    jalali = JalaliDate(today, locale="fa").strftime("%d %B %Y")
    return title, f"""<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8">
<title>{title_html}</title><style>{fonts}{CSS}
:root {{ --footer-id: "{doc_id} · {version}"; }}
</style></head><body>
<div class="page-header"><img src="{data_uri('ngcorion-logo-small.png')}" alt=""></div>
<div class="page-kind">{kind_of(doc_id)}</div>
<div class="page-title">{title_html}</div>
<section class="cover">
  <div class="brand">
    <img class="logo" src="{data_uri('ngcorion-logo.png')}" alt="{PRODUCT}">
    <img class="symbol" src="{data_uri('ngcorion-symbol.jpg')}" alt="">
  </div>
  <div class="band">
    <h1>{title_html}</h1>
    <div class="kind">{kind_of(doc_id)}</div>
  </div>
  <table>
    <tr><th scope="row">محصول</th><td>{PRODUCT}</td></tr>
    <tr><th scope="row">نسخهٔ محصول</th><td dir="ltr">{html.escape(version)}</td></tr>
    <tr><th scope="row">شناسهٔ سند</th><td dir="ltr">{doc_id}</td></tr>
    <tr><th scope="row">تاریخ تولید</th><td>{jalali} <bdi dir="ltr">({today.isoformat()})</bdi></td></tr>
    <tr><th scope="row">منبع</th><td dir="ltr"><code>{html.escape(source.relative_to(ROOT).as_posix())}</code></td></tr>
  </table>
  <div class="note">این PDF به‌طور خودکار از متن Markdown مخزن ساخته شده است؛ مرجع، همان متن است.</div>
</section>
<nav class="toc"><h2>فهرست مطالب</h2>{md.toc}</nav>
<main>{body}</main></body></html>"""


def write_pdf(markup: str, target: Path) -> None:
    doc = HTML(string=markup, url_fetcher=URLFetcher(allowed_protocols=("data",))).render(
        font_config=FontConfiguration())
    for page in doc.pages:
        # Relative file links must survive HTML layout without gaining a machine-local base URL.
        page.links[:] = [
            (kind, link.removeprefix(PDF_LINK_SCHEME) if kind == "external" else link, rect, box)
            for kind, link, rect, box in page.links
        ]
    doc.write_pdf(target, pdf_tags=True)


def check_pdf(target: Path, title: str, footer: str) -> None:
    reader = PdfReader(target)
    root = reader.root_object
    if root.get("/Lang") != "fa" or "/StructTreeRoot" not in root:
        raise ValueError(f"{target.name}: missing Persian language or PDF tags")
    if not reader.outline or reader.outline[0].title != title or not reader.named_destinations:
        raise ValueError(f"{target.name}: missing or incorrect bookmarks and contents destinations")
    count = len(reader.pages)
    if count < 3 or f"{footer} · {count} / {count}" not in reader.pages[-1].extract_text():
        raise ValueError(f"{target.name}: incomplete document or missing page numbers")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=ROOT / "dist/docs", help="output directory (default dist/docs)")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    version = product_version()
    fonts = font_css()
    pdf_names = {ROOT / src: pdf for src, pdf, _ in DOCS}
    for src, pdf, doc_id in DOCS:
        title, markup = render(ROOT / src, pdf_names, doc_id, version, fonts)
        target = args.out / pdf
        write_pdf(markup, target)
        check_pdf(target, title, f"{doc_id} · {version}")
        print(f"{target}  ({target.stat().st_size // 1024} KB)  {title}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
