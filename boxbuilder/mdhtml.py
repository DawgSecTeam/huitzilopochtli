"""Markdown -> standalone themed HTML page for the box README, rendered at
build time and uploaded as the `theme-readme` attachment (build-machine
only; the agent never renders). Supports only the small Markdown subset the
READMEs use; everything is HTML-escaped *before* markup is applied, and
hrefs are limited to http(s)/mailto/relative URLs.
"""
import html
import re

from common.html_shell import accent_css, masthead_html, page_shell

_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*)$")
_HR_RE = re.compile(r"^-{3,}$|^\*{3,}$")
_UL_RE = re.compile(r"^[-*]\s+(.*)$")
_OL_RE = re.compile(r"^\d+[.)]\s+(.*)$")
_BQ_RE = re.compile(r"^>\s?(.*)$")
_BOLD_RE = re.compile(r"\*\*(.+?)\*\*")
_EM_RE = re.compile(r"\*([^*\n]+?)\*")
_CODE_RE = re.compile(r"`([^`]+)`")
_LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)")
_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):")
_SAFE_SCHEMES = {"http", "https", "mailto"}


def _safe_href(url: str) -> bool:
    """Allow http(s)/mailto and scheme-less (relative, #fragment) links only:
    escaping stops attribute breakout but not a `javascript:`/`data:` href.
    Browsers drop control chars when parsing a scheme, so any control char
    makes the link unsafe rather than scheme-less."""
    raw = html.unescape(url)
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        return False
    m = _SCHEME_RE.match(raw)
    return m is None or m.group(1).lower() in _SAFE_SCHEMES


def _link(m):
    text, url = m.group(1), m.group(2)
    return f'<a href="{url}">{text}</a>' if _safe_href(url) else text


def _inline(text: str) -> str:
    # Code spans are stashed behind placeholders first, so bold/link markup
    # never touches their contents.
    esc = html.escape(text)
    codes = []

    def _stash(m):
        codes.append(m.group(1))
        return f"\x00{len(codes) - 1}\x00"

    def _unstash(m):
        return f"<code>{codes[int(m.group(1))]}</code>"

    esc = _CODE_RE.sub(_stash, esc)
    esc = _BOLD_RE.sub(r"<strong>\1</strong>", esc)
    esc = _EM_RE.sub(r"<em>\1</em>", esc)
    esc = _LINK_RE.sub(_link, esc)
    return re.sub("\x00(\\d+)\x00", _unstash, esc)


def markdown_to_html(md_text: str) -> str:
    out = []
    para = []
    list_tag = None
    list_items = []
    quote_buf = []
    code_buf = None

    def close_para():
        nonlocal para
        if para:
            out.append(f"<p>{_inline(' '.join(para))}</p>")
            para = []

    def close_list():
        nonlocal list_tag, list_items
        if list_tag:
            out.append(f"<{list_tag}>")
            for item_lines in list_items:
                out.append(f"<li>{_inline(' '.join(item_lines))}</li>")
            out.append(f"</{list_tag}>")
            list_tag = None
            list_items = []

    def close_quote():
        nonlocal quote_buf
        if quote_buf:
            inner = markdown_to_html("\n".join(quote_buf))
            out.append(f"<blockquote>{inner}</blockquote>")
            quote_buf = []

    for raw in md_text.replace("\r\n", "\n").split("\n"):
        if code_buf is not None:
            if raw.strip().startswith("```"):
                out.append(
                    "<pre><code>"
                    + html.escape("\n".join(code_buf))
                    + "</code></pre>"
                )
                code_buf = None
            else:
                code_buf.append(raw)
            continue

        stripped = raw.strip()
        if stripped.startswith("```"):
            close_para()
            close_list()
            close_quote()
            code_buf = []
            continue
        if not stripped:
            close_para()
            close_list()
            close_quote()
            continue
        m = _BQ_RE.match(stripped)
        if m:
            close_para()
            close_list()
            quote_buf.append(m.group(1))
            continue
        close_quote()
        m = _HEADING_RE.match(stripped)
        if m:
            close_para()
            close_list()
            level = len(m.group(1))
            out.append(f"<h{level}>{_inline(m.group(2))}</h{level}>")
            continue
        if _HR_RE.match(stripped):
            close_para()
            close_list()
            out.append("<hr>")
            continue
        m = _UL_RE.match(stripped)
        if m:
            close_para()
            if list_tag != "ul":
                close_list()
                list_tag = "ul"
            list_items.append([m.group(1)])
            continue
        m = _OL_RE.match(stripped)
        if m:
            close_para()
            if list_tag != "ol":
                close_list()
                list_tag = "ol"
            list_items.append([m.group(1)])
            continue
        if list_tag and list_items:
            list_items[-1].append(stripped)
            continue
        close_list()
        para.append(stripped)

    if code_buf is not None:  # unterminated fence -- flush what we have
        out.append("<pre><code>" + html.escape("\n".join(code_buf)) + "</code></pre>")
    close_para()
    close_list()
    close_quote()
    return "\n".join(out)


def render_readme_page(md_text: str, theme: dict | None = None,
                       logo_b64: str | None = None) -> str:
    """Markdown -> self-contained themed HTML page string; `theme` brands the
    masthead (accent validated upstream, logo_b64 pre-encoded by the
    caller)."""
    theme = theme or {}
    title = str(theme.get("title") or "README")
    organization = theme.get("organization")
    body = f"""{masthead_html(title, organization, logo_b64)}
<div class="prose">
{markdown_to_html(md_text)}
</div>"""
    return page_shell(f"{title} — README", body, accent=accent_css(theme.get("accent")))
