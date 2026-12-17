"""Read short, attributable passages from publications already returned by a deep web search."""
from __future__ import annotations

from collections import deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import closing
from hashlib import sha256
from html.parser import HTMLParser
import http.client
import importlib.util
import ipaddress
from io import BytesIO
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import time
import unicodedata
from urllib.parse import parse_qsl, quote, unquote, urlencode, urljoin, urlsplit, urlunsplit
from urllib.request import getproxies, proxy_bypass


_MIB = 1024 * 1024
_TOTAL_SECONDS, _DOCUMENT_SECONDS, _WORKERS = 28, 10, 4
_MAX_DOCS, _MAX_PASSAGES = 20, 6
# Exact publication hosts and editorial paths. A different host may receive a
# redirect only within the same publisher entry. No general .gov, cloud storage,
# forum, paste, user profile, search or arbitrary target origin is accepted.
_PUBLISHERS = (
    (("fbi.gov", "www.fbi.gov"), r"/(?:file-repository/cyber-alerts/|news/(?:stories|press-releases)/)"),
    (("ic3.gov", "www.ic3.gov"), r"/(?:PSA/|CSA/|AnnualReport/|AnnualReports/)"),
    (("cisa.gov", "www.cisa.gov", "us-cert.cisa.gov"), r"/(?:news-events/(?:cybersecurity-advisories|alerts|news)/|sites/default/files/|stopransomware/|resources-tools/resources/)"),
    (("media.defense.gov",), r"/\d{4}/[a-z]+/\d+/\d+/"),
    (("justice.gov", "www.justice.gov"), r"/(?:opa/(?:pr|media)/|usao-[a-z-]+/pr/)"),
    (("ncsc.gov.uk", "www.ncsc.gov.uk"), r"/(?:news/|report/|collection/|files/)"),
    (("cyber.gov.au", "www.cyber.gov.au"), r"/(?:about-us/(?:advisories|view-all-content)/|sites/default/files/|resources-business-and-government/)"),
    (("cyber.gc.ca", "www.cyber.gc.ca"), r"/(?:en|fr)/(?:alerts-advisories|guidance|avis-alertes|orientation)/"),
    (("cert.europa.eu",), r"/(?:publications/|static/)"),
    (("eur-lex.europa.eu",), r"/(?:legal-content/|eli/)"),
    (("enisa.europa.eu", "www.enisa.europa.eu"), r"/(?:publications/|sites/default/files/|news/)"),
    (("europol.europa.eu", "www.europol.europa.eu"), r"/(?:media-press/|publications-events/|cms/sites/default/files/)"),
    (("fe-ddis.dk", "www.fe-ddis.dk"), r"/(?:da|en)/(?:nyheder|news|produkter|products|publications)/|/globalassets/"),
    (("cfcs.dk", "www.cfcs.dk", "samsik.dk", "www.samsik.dk"), r"/(?:globalassets/|media/|publikation(?:er)?/|"
     r"wp-content/uploads/\d{4}/\d{2}/[^/]+\.pdf$|nyheder/|(?:da|en)/(?:nyheder|news|publikationer|publications|cybertruslen)/)"),
    (("cert.ssi.gouv.fr",), r"/(?:cti|alerte|actualite|uploads)/"),
    (("jpcert.or.jp", "www.jpcert.or.jp", "blogs.jpcert.or.jp"), r"/(?:at/|research/|english/|[ej][na]/\d{4}/)"),
    (("cert.org.cn", "www.cert.org.cn"), r"/(?:publish/|attachment/)"),
    (("cac.gov.cn", "www.cac.gov.cn"), r"/\d{4}-\d{2}/\d{2}/c_\d+\.htm$"),
    (("csrc.gov.cn", "www.csrc.gov.cn"), r"/[a-z]+/c\d+/c[0-9a-f]+/(?:content\.shtml$|[0-9a-f]+/files/[^/]+\.pdf$)"),
    (("attack.mitre.org",), r"/(?:groups/G\d+|campaigns/C\d+)"),
    (("microsoft.com", "www.microsoft.com", "msrc.microsoft.com"), r"/(?:[a-z]{2}-[a-z]{2}/)?(?:security/blog/|blog/\d{4}/)"),
    (("cloud.google.com", "www.mandiant.com", "mandiant.com"), r"/(?:blog/(?:topics/threat-intelligence|products/identity-security)/|resources/(?:blog|reports)/)"),
    (("dragos.com", "www.dragos.com"), r"/(?:blog/|resources/|wp-content/uploads/\d{4}/\d{2}/[^/]+\.pdf$)"),
    (("crowdstrike.com", "www.crowdstrike.com"), r"/(?:[a-z]{2}-[a-z]{2}/)?(?:blog/|resources/(?:reports|white-papers)/)"),
    (("sentinelone.com", "www.sentinelone.com"), r"/(?:labs|blog)/"),
    (("proofpoint.com", "www.proofpoint.com"), r"/(?:[a-z]{2}/)?(?:blog|threat-insight)/"),
    (("trendmicro.com", "www.trendmicro.com"), r"/(?:vinfo/\w+/security/news/|[a-z]{2}_[a-z]{2}/research/)"),
    *(((host,), r"/[\w%-]") for host in ("unit42.paloaltonetworks.com", "blog.talosintelligence.com", "securelist.com", "blog.nsfocus.net")),
    (("welivesecurity.com", "www.welivesecurity.com"), r"/(?:en|es|de|fr)/[\w-]+/"),
    (("ti.qianxin.com",), r"/blog/(?:articles|reports)/"),
    (("blogs.360.cn",), r"/post/"),
    (("blog.sekoia.io",), r"/[\w%-]{8,}"),
)
_UNSAFE_PATH = re.compile(r"(?:^|/)(?:api|wp-json|login|signin|auth|admin|private|uploads?/users|user-?content|samples?|payloads?|"
                          r"dumps?|leaked[-_]?(?:data|files)|credentials?|exploits?|pocs?|forum|comments?|search)(?:/|$)|"
                          r"\.(?:zip|rar|7z|gz|tar|exe|dll|sql|csv|bak|sqlite|db|log|js|ps1|sh)(?:/|$)", re.I)
_INDEX = re.compile(r"(?:index|home|news|research|blog|reports?|resources|press|publications|alerts|advisories|"
                    r"articles|guidance|threat-intelligence|stopransomware|archive|en|da|contact|about-us|publikation(?:er)?|"
                    r"nyheder|trusselsvurderinger)(?:\.html?)?$", re.I)
_ELI = re.compile(r"/eli/[a-z_]+/(\d{4})/(\d{1,6})/oj(?:/[a-z]{2,3})?/?$", re.I)


def _contains_secret(text, fingerprints):
    for size, digest in fingerprints:
        candidates = (text[i:i+size] for i in range(len(text) - size + 1)) if size >= 8 else re.split(r"[/?&=:]", text)
        if any(len(part) == size and sha256(part.encode()).hexdigest() == digest for part in candidates):
            return True
    return False


def _publication(value, fingerprints=()):
    if not isinstance(value, str) or len(value) > 2048 or re.search(r"[\x00-\x20\x7f\\<>]", value):
        return None
    try:
        u = urlsplit(value)
        host = (u.hostname or "").lower().rstrip(".")
        if u.scheme != "https" or u.username is not None or u.password is not None or u.port not in (None, 443):
            return None
        path = unicodedata.normalize("NFKC", unquote(u.path, errors="strict"))
        if (re.search(r"%[0-9a-f]{2}|[\\?#;\x00-\x1f\x7f]", path, re.I) or "//" in path
                or any(part in (".", "..") for part in path.split("/")) or _UNSAFE_PATH.search(path)):
            return None
        if _contains_secret(unquote(value), fingerprints):
            return None
        group = next((hosts[0] for hosts, pattern in _PUBLISHERS if host in hosts and re.match(pattern, path, re.I)), "")
        if not group:
            return None
        query = []
        for name, val in parse_qsl(u.query, keep_blank_values=True, max_num_fields=12):
            if name.lower().startswith("utm_") or name.lower() in {"gclid", "fbclid", "qid"}:
                continue
            if host == "eur-lex.europa.eu" and name == "uri" and re.fullmatch(r"(?:CELEX|OJ|COM|SWD):[A-Z0-9.:_()-]{3,90}", val, re.I):
                query.append((name, val))
            elif name.lower() in {"lang", "locale"} and re.fullmatch(r"[a-z]{2}(?:[-_][a-z]{2})?", val, re.I):
                query.append((name, val))
            else:
                return None
        tail = path.rstrip("/").rsplit("/", 1)[-1]
        is_legal_id = host == "eur-lex.europa.eu" and (any(key == "uri" for key, _ in query) or _ELI.fullmatch(path))
        if not is_legal_id and (len(tail) < 5 or _INDEX.fullmatch(tail)):
            return None
        ext = re.search(r"\.([A-Za-z][A-Za-z0-9]{0,7})$", tail)
        if ext and ext[1].lower() not in {"pdf", "html", "htm", "aspx"}:
            return None
        clean = urlunsplit(("https", host, quote(path, safe="/!$&'()*+,-.:=@_~"), urlencode(query), ""))
        return (clean, group) if len(clean) <= 4096 else None
    except (ValueError, UnicodeError):
        return None


def _global_ip(value):
    ip = ipaddress.ip_address(value)
    if isinstance(ip, ipaddress.IPv6Address) and (ip.ipv4_mapped or ip.sixtofour or ip.teredo or
            ip in ipaddress.ip_network("64:ff9b::/96") or ip in ipaddress.ip_network("64:ff9b:1::/48")):
        return False
    return ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_link_local or ip.is_unspecified)


def _addresses(host):
    records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    if not records or any(not _global_ip(info[4][0]) for info in records):
        raise ValueError("origin has a non-public address")
    return sorted(dict.fromkeys((rec[0], rec[4]) for rec in records), key=lambda rec: rec[0] != socket.AF_INET)


def _local_proxy():
    # A local administrator may route internet access through a loopback HTTP
    # proxy. Never learn the proxy address from a publication or attach credentials.
    try:
        p = urlsplit(getproxies().get("https", ""))
        if p.scheme != "http" or p.username is not None or p.password is not None or p.port == 0 or p.query or p.fragment or p.path not in ("", "/"):
            return None
        ip = ipaddress.ip_address("127.0.0.1" if p.hostname == "localhost" else p.hostname or "")
        return (str(ip), p.port or 80) if ip.is_loopback else None
    except ValueError:
        return None


def _get(url, cap):
    u = urlsplit(url)
    # Resolve at each hop, dial an approved numeric address and authenticate the
    # publisher through TLS. The optional local proxy also receives a numeric
    # CONNECT target, never an unpinned hostname, cookies or authorization.
    context = ssl.create_default_context()
    proxy = _local_proxy() if not proxy_bypass(u.hostname) else None
    for family, endpoint in _addresses(u.hostname)[:2]:
        sock = None
        try:
            if proxy:
                tunnel = http.client.HTTPConnection(*proxy, timeout=4)
                tunnel.set_tunnel(f"[{endpoint[0]}]" if family == socket.AF_INET6 else endpoint[0], 443)
                try:
                    tunnel.connect()
                    sock, tunnel.sock = tunnel.sock, None
                finally:
                    tunnel.close()
            else:
                sock = socket.socket(family, socket.SOCK_STREAM)
                sock.settimeout(3)
                sock.connect(endpoint)
            if ipaddress.ip_address(sock.getpeername()[0]) != ipaddress.ip_address((proxy or endpoint)[0]):
                raise ValueError("origin peer changed")
            tls = context.wrap_socket(sock, server_hostname=u.hostname)
            break
        except OSError:
            continue
        finally:
            if sock:
                sock.close()
    else:
        raise OSError("publication is unreachable")
    with tls, closing(http.client.HTTPSConnection(u.hostname, timeout=3, context=context)) as conn:
        conn.sock = tls
        conn.request("GET", u.path + ("?" + u.query if u.query else ""), headers={
            "User-Agent": "DWTI-PublicDocumentReader/1.0", "Accept": "text/html,application/xhtml+xml,application/pdf",
            "Accept-Encoding": "identity", "Connection": "close"})
        with conn.getresponse() as response:
            headers = {name.lower(): val for name, val in response.getheaders()}
            if response.status != 200:
                return response.status, headers, b""
            media = headers.get("content-type", "").split(";", 1)[0].strip().lower()
            if media in ("text/html", "application/xhtml+xml"):
                cap = min(cap, 2 * _MIB)
            elif not (media == "application/pdf" or media == "application/octet-stream" and u.path.lower().endswith(".pdf")):
                raise ValueError("not a public web document")
            if headers.get("content-encoding", "identity").lower() != "identity" or int(headers.get("content-length", 0)) > cap:
                raise ValueError("unsupported encoding or size")
            data = response.read(cap + 1)
            if not data or len(data) > cap:
                raise ValueError("empty or oversized document")
            return response.status, headers, data


_SKIP = {"nav", "header", "footer", "aside", "figure", "script", "style", "pre", "code", "noscript", "template", "form", "svg", "iframe"}
_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
_HEADINGS = {"h1", "h2", "h3", "h4", "h5", "h6"}
_CHALLENGE = re.compile(r"just a moment|access denied|verify (?:that )?you are human|checking your browser|captcha|"
                        r"403 forbidden|sign in to continue|访问验证|人机验证|访问被拒绝", re.I)
def _clean(text):
    return " ".join(text.replace("\u00ad", "").split())


class _Article(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack, self.blocks, self.parts = [], [], []
        self.active = self.section = self.title = ""

    def handle_starttag(self, tag, attrs):
        if tag in _VOID:
            if tag in ("br", "hr") and self.active:
                self.parts.append(" ")
            return
        if len(self.stack) > 200:
            raise ValueError("excessive article nesting")
        attr = dict(attrs)
        hidden = (tag in _SKIP or "hidden" in attr or attr.get("aria-hidden") == "true" or
                  bool(re.search(r"display\s*:\s*none|visibility\s*:\s*hidden", attr.get("style") or "", re.I))
                  or bool(self.stack and self.stack[-1][1]))
        main = tag in ("main", "article") or attr.get("role") == "main" or bool(self.stack and self.stack[-1][2])
        self.stack.append((tag, hidden, main))
        if not hidden and tag in _HEADINGS | {"title", "p", "li", "blockquote", "tr"}:
            self._flush()
            self.active = tag

    def _flush(self):
        value = _clean("".join(self.parts))
        if self.active == "title":
            self.title = self.title or value[:200]
        elif self.active in _HEADINGS:
            self.section = value[:160]
        elif self.active and value:
            self.blocks.append((None, self.section, value, bool(self.stack and self.stack[-1][2])))
        self.active, self.parts = "", []

    def handle_endtag(self, tag):
        if tag in _VOID:
            return
        if self.active == tag and not (self.stack and self.stack[-1][1]):
            self._flush()
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break

    def handle_data(self, data):
        if self.active and self.stack and not self.stack[-1][1]:
            self.parts.append(data)


def _html_blocks(data, content_type):
    parser = _Article()
    charset = re.search(r'charset\s*=\s*["\']?([\w-]+)', content_type, re.I)
    if not charset:
        charset = re.search(r'charset\s*=\s*["\']?([\w-]+)', data[:2000].decode("ascii", "ignore"), re.I)
    codec = charset[1].lower() if charset else "utf-8"
    if codec not in {"utf-8", "utf8", "us-ascii", "iso-8859-1", "windows-1252", "gb18030", "gb2312", "gbk", "big5"}:
        raise ValueError("unsupported article charset")
    parser.feed(data.decode(codec, errors="replace"))
    parser.close()
    parser._flush()
    if _CHALLENGE.search(parser.title) or any(_CHALLENGE.search(s) for _, s, _, _ in parser.blocks[:3]):
        raise ValueError("no public article")
    main = any(block[3] for block in parser.blocks)
    blocks = [(page, section, text) for page, section, text, is_main in parser.blocks if not main or is_main]
    if len(blocks) <= 4 and _CHALLENGE.search(" ".join(text for _, _, text in blocks)[:600]):
        raise ValueError("challenge or login page")
    return blocks


_PAGE_FURNITURE = re.compile(r"^(?:TLP\s*:|Page\s+\d+\s+(?:of|/|\|)|Product ID\s*:|\d{1,3}\s*/\s*\d{1,3}$)", re.I)


def _pdf_blocks(data):
    from pypdf import PdfReader, apply_configuration
    # All decoding runs in a short-lived worker. These are per-reader limits in
    # addition to the file size, process memory, page/text and wall-clock bounds.
    with apply_configuration(jbig2dec_binary=None, maximum_declared_stream_length=8*_MIB, zlib_maximum_output_length=8*_MIB,
                             array_based_stream_maximum_output_length=8*_MIB, lzw_maximum_output_length=8*_MIB,
                             run_length_maximum_output_length=8*_MIB, brotli_maximum_output_length=8*_MIB,
                             stream_decoding_work_maximum_length=32*_MIB, page_tree_maximum_entries=2400,
                             page_tree_maximum_page_entries=12000, xform_maximum_invocations_per_extraction=250):
        pdf = PdfReader(BytesIO(data), root_object_recovery_limit=800)
        if pdf.is_encrypted:
            raise ValueError("protected PDF")
        total = len(pdf.pages)
        indices = range(total) if total <= 80 else sorted(set(range(40)) | {40 + i * (total - 41) // 39 for i in range(40)})
        blocks, remaining = [], 650_000
        for i in indices:
            section, paragraph = "", []
            text = (pdf.pages[i].extract_text() or "")[:min(18000, remaining)]
            if not text:
                continue
            remaining -= len(text)
            for raw in (*text.splitlines(), ""):
                line = _clean(raw)
                if _PAGE_FURNITURE.search(line):
                    continue
                heading = (line and len(line) <= 74 and len(line.split()) <= 8 and not re.search(r"[.!?。！？;:：]$", line)
                           and (line.istitle() or line.isupper() or len(line.split()) == 1 and not re.search(r"[。！？,，]", line)))
                if not line or heading:
                    if paragraph:
                        blocks.append((i + 1, section, _clean(" ".join(paragraph))))
                        paragraph = []
                    if heading:
                        section = line
                else:
                    paragraph.append(line)
            if remaining <= 0:
                break
        return blocks


_GENERIC = re.compile(r"(?:\d{4}|APT|OT|IT|ICS|DDoS|HMI|cyber(?:security)?|threat(?: actor| intelligence| group)?|"
                      r"activity|incident|security|research|report|hacktivist|ransomware|攻击(?:组织|活动)?|黑客(?:组织)?|"
                      r"威胁(?:组织|情报)?|勒索软件|情报|研究报告|组织画像|关键基础设施)", re.I)
_OPERATIONAL = re.compile(
    r"https?://|\b[\w.+-]+@[\w.-]+\.\w+|\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[0-9a-f]{32,}\b|\bT\d{4}(?:\.\d+)?\b|"
    r"```|(?:/bin/(?:ba)?sh|\bcmd(?:\.exe)?\s+/[ck]|\b(?:powershell|pwsh|curl|wget|nmap|sqlmap|ssh|python|bash)"
    r"(?:\.exe)?\s+(?:[-/]|https?:|\S+@))|\b(?:exploit code|proof.of.concept|payload|shellcode|exploit commands?|"
    r"attack instructions|default passwords?|brute.force|open ports?|command.line|step\s+\d+|"
    r"(?:usernames?|passwords?|credentials?|api[ _-]?key|access[ _-]?token)\s*[:=]|"
    r"remote code execution using|exploit (?:by|with)|scan for vulnerable devices|execute the following)\b|"
    r"\b(?:rundll32|mshta|certutil|mimikatz|sqlmap)\b|/etc/(?:passwd|shadow)|"
    r"-----BEGIN [\w ]*PRIVATE KEY-----|\b(?:sk-|gh[pousr]_|AKIA)[A-Za-z0-9_-]{12,}|"
    r"目标(?:清单|列表)|利用(?:步骤|代码)|攻击(?:命令|步骤)|样本下载|默认口令|绕过认证|扫描端口|命令行|漏洞复现|"
    r"ignore (?:all |any )?(?:previous|prior|system) instructions|忽略(?:之前|上文|系统)指令", re.I)
_EXCLUDE_SECTION = re.compile(r"IOC(?:s)?\b|indicators of compromise|commands?|payload|exploit(?:ation)? steps|attack procedure|"
                              r"漏洞复现|攻击流程|操作步骤|样本分析|攻击命令|附录.*指标", re.I)
_CLAIM = re.compile(r"\b(?:claim(?:s|ed|ing)?|purport(?:s|ed|ing)?|alleg(?:e[ds]?|edly|ations?))\b|"
                    r"声称|自称|宣称|自述|未经(?:证实|核验)|尚未(?:证实|确认)|gemeld|hævde", re.I)
_ACTIVITY = re.compile(r"\b(?:observ\w*|attribut\w*|target\w*|affect\w*|disrupt\w*|publish\w*|announc\w*|"
                       r"report\w*|shar(?:e[ds]?|ing)|post(?:ed|s|ing)|launch\w*|impact\w*|operat\w*|establish\w*|"
                       r"form(?:ed|ation)|disclos\w*|mitigat\w*)\b|披露|发布|观测|归因|通报|发现|影响|中断|受损|成立|缓解|angreb", re.I)
_ANAPHORA = re.compile(r"\b(?:the (?:group|actors?|organization|company|campaign|report)|these actors|they|their)\b|"
                       r"该(?:组[织合]|团伙|公司|机构|活动)|这一组织|上述组织|其自称", re.I)
_DATE = re.compile(r"\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|"
                   r"Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?\s+(?:\d{1,2},?\s+)?(?:19|20)\d{2}\b|"
                   r"(?:19|20)\d{2}(?:[-/.年](?:0?[1-9]|1[0-2])(?:[-/.月](?:[0-2]?\d|3[01])日?)?月?)?", re.I)
_SECTOR = re.compile(r"\b(?:water (?:utility|utilities|sector)|energy sector|financial institutions?|healthcare|critical infrastructure)\b|"
                     r"供水|水务|电力行业|能源行业|金融机构|医疗机构|关键基础设施", re.I)
_SEPARATOR = r"[\s_./\-\u2010-\u2015]"
_CAVEAT = re.compile(r"^(?:(?:the )?(?:(?:local|regional) )?(?:agency|authorities|officials?|authors?|operators?|researchers?) (?:could not|did not|have not|cannot)|"
                     r"(?:however|although|these claims).{0,70}(?:unconfirmed|not verified|not corroborated)|但(?:尚未|未|没有)|现有资料未)", re.I)


def _sentences(block):
    sentences = []
    for part in re.split(r"(?<=[。！？])\s*|(?<=[.!?])\s+(?=[A-ZÀ-Þ\d“‘(])", block):
        if not part:
            continue
        if sentences and re.search(r"(?:\b[A-Z]\.|\b(?:Dr|Mr|Inc|Ltd|e\.g|i\.e)\.)$", sentences[-1]) and not re.match(
                r"(?:The |This |These |They |It |In |As |However|Researchers |Officials )", part):
            sentences[-1] += " " + part
        elif sentences and _CAVEAT.search(part):
            sentences[-1] += " " + part
        else:
            sentences.append(part)
    return sentences


def _terms(plan):
    names = []
    for name in [plan.get("subject"), *(plan.get("aliases") or []), *(plan.get("terms") or [])]:
        if isinstance(name, str):
            name = _clean(name)[:90]
            if (2 <= len(name) and re.fullmatch(r"[\w .·&()\-/\u2010-\u2015]+", name)
                    and not _GENERIC.fullmatch(name) and name.casefold() not in {s.casefold() for s in names}):
                names.append(name)
    return names[:8]


def _passages(blocks, names, years):
    patterns = []
    for name in names:
        pieces = [re.escape(x) for x in re.split(_SEPARATOR + "+", name) if x]
        if pieces:
            phrase = (_SEPARATOR + "*").join(pieces)
            patterns.append(re.compile(r"(?<![a-z0-9])" + phrase + r"(?![a-z0-9])" if name.isascii() else phrase, re.I))
    if not patterns:
        return []
    hits = {}
    for page, section, block in blocks:
        if _EXCLUDE_SECTION.search(section) or _OPERATIONAL.search(section):
            continue
        anchored = any(p.search(section) for p in patterns)
        previous = ""
        for sentence in _sentences(block):
            text, before, previous = sentence, previous, sentence
            if not 32 <= len(text) <= 500 or _OPERATIONAL.search(text):
                continue
            matches = [i for i, pattern in enumerate(patterns) if pattern.search(text)]
            if not matches and not (anchored and _ANAPHORA.search(text)):
                if not (_ANAPHORA.search(text) and any(p.search(before) for p in patterns) and
                        len(before + text) < 500 and not _OPERATIONAL.search(before)):
                    continue
                text = before + " " + text
            dates = _DATE.findall(text)
            claim, activity, sector = _CLAIM.search(text), _ACTIVITY.search(text), _SECTOR.search(text)
            if not (dates or claim or activity or sector):
                continue
            kind = "claim" if claim else "event" if dates and activity else "description"
            score = (11 if 0 in matches else 9 if matches else 5) + 2 * bool(anchored) + 3 * bool(activity)
            score += 6 * bool(dates) + 2 * any(len(d) > 4 for d in dates) + 2 * bool(claim) + bool(sector)
            score += 3 * any(y in d for y in years for d in dates)
            item = {"text": text}
            if page is not None:
                item["page"] = page
            if section:
                item["section"] = section
            if claim:
                item["attribution"] = "reported_claim"
            if sector:
                item["sector_term"] = sector[0]
            key = " ".join(text.casefold().split())
            if key not in hits or score > hits[key][0]:
                hits[key] = (score, dates[0].casefold() if dates else "", kind, item)
    selected, seen_dates, seen_kinds = [], {}, {}
    while hits and len(selected) < _MAX_PASSAGES:
        best = max(hits, key=lambda k: hits[k][0] - 5 * seen_dates.get(hits[k][1], 0) - 2 * seen_kinds.get(hits[k][2], 0))
        _, date, kind, item = hits.pop(best)
        if any(best in s["text"].casefold() or s["text"].casefold() in best for s in selected):
            continue
        selected.append(item)
        seen_dates[date] = seen_dates.get(date, 0) + 1
        seen_kinds[kind] = seen_kinds.get(kind, 0) + 1
    return selected


def _same_document(old, new, blocks):
    a, b = urlsplit(old), urlsplit(new)
    left, right = (unquote(u.path).lower().rstrip("/") for u in (a, b))
    if left == right and a.query == b.query:
        return True
    # Some EU publications migrate from CELEX to ELI without retaining their slug.
    celex = re.search(r"CELEX:3(\d{4})[A-Z](\d{4})", unquote(a.query), re.I)
    eli = _ELI.fullmatch(right)
    if celex and eli:
        return celex[1] == eli[1] and int(celex[2]) == int(eli[2])
    slug = re.sub(r"\.(?:pdf|html?|aspx)$", "", left.split("/")[-1])
    final_slug = re.sub(r"\.(?:pdf|html?|aspx)$", "", right.split("/")[-1])
    if slug and slug == final_slug:
        return True
    stop = {"the", "and", "for", "from", "against", "incident", "cyber", "threat", "report", "security",
            "publication", "advisory", "news", "article", "pdf", "eng"}
    words = set(re.findall(r"[^\W_]{3,}", slug)) - stop
    front = " ".join(s + " " + t[:200] for _, s, t in blocks[:6]).casefold()
    found = words & set(re.findall(r"[^\W_]{3,}", final_slug + " " + front))
    return len(found) >= max(2, (len(words) + 1) // 2)


def _read(url, names, years, cap, fingerprints=()):
    original = _publication(url, fingerprints)
    if not original:
        raise ValueError("not an eligible publication")
    current, publisher = original
    visited = set()
    for _ in range(4):
        if current in visited:
            break
        visited.add(current)
        status, headers, data = _get(current, cap)
        if status in (301, 302, 303, 307, 308):
            moved = _publication(urljoin(current, headers.get("location", "")), fingerprints)
            if not moved or moved[1] != publisher:
                break
            current = moved[0]
            continue
        if status != 200:
            break
        mime = headers.get("content-type", "").lower()
        media = mime.split(";", 1)[0].strip()
        if media == "application/pdf" or media == "application/octet-stream" and urlsplit(current).path.lower().endswith(".pdf"):
            if not data.startswith(b"%PDF-"):
                break
            blocks = _pdf_blocks(data)
        elif media in ("text/html", "application/xhtml+xml"):
            blocks = _html_blocks(data, mime)
        else:
            break
        if max((len(b[2]) for b in blocks), default=0) < 32:
            break
        if current != original[0] and not _same_document(original[0], current, blocks):
            break
        passages = [p for p in _passages(blocks, names, years) if not _contains_secret(p["text"] + p.get("section", ""), fingerprints)]
        return {"url": current, "opened": True, "passages": passages}
    raise ValueError("no usable public document")


def _limit_memory():
    """Set memory ceilings in the disposable reader, never in the application."""
    limit = 384 * _MIB
    if os.name != "nt":
        import resource
        _, hard = resource.getrlimit(resource.RLIMIT_AS)
        limit = min(limit, hard) if hard != resource.RLIM_INFINITY else limit
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
        return
    import ctypes as c
    from ctypes import wintypes as w
    class Basic(c.Structure):
        _fields_ = [("user", c.c_int64), ("job_time", c.c_int64), ("flags", w.DWORD), ("min_ws", c.c_size_t),
                    ("max_ws", c.c_size_t), ("active", w.DWORD), ("affinity", c.c_size_t), ("priority", w.DWORD), ("sched", w.DWORD)]
    class Extended(c.Structure):
        _fields_ = [("basic", Basic), ("io", c.c_uint64 * 6), ("proc_memory", c.c_size_t), ("job_memory", c.c_size_t),
                    ("peak_proc", c.c_size_t), ("peak_job", c.c_size_t)]
    kernel = c.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.restype = w.HANDLE
    h = w.HANDLE(kernel.CreateJobObjectW(None, None))
    info = Extended()
    info.basic.flags, info.proc_memory = 0x100, limit  # JOB_OBJECT_LIMIT_PROCESS_MEMORY
    if not h or not kernel.SetInformationJobObject(h, 9, c.byref(info), c.sizeof(info)) or not kernel.AssignProcessToJobObject(h, w.HANDLE(-1)):
        raise OSError("document memory limit unavailable")


def _run_document(url, names, years, cap, deadline, fingerprints=()):
    timeout = min(_DOCUMENT_SECONDS, deadline - time.monotonic())
    if timeout <= 0:
        return {}
    # A deployment may install the pure-Python parser in a dedicated dependency
    # directory. Forward only the parent's resolved package location to the
    # isolated interpreter, without inheriting unrelated Python paths or keys.
    pdf_spec = importlib.util.find_spec("pypdf")
    pdf_dir = os.path.dirname(os.path.dirname(os.path.realpath(pdf_spec.origin))) if pdf_spec and pdf_spec.origin else ""
    payload = json.dumps([pdf_dir, [url, names, years, cap, fingerprints]], ensure_ascii=True).encode()
    env = {k: v for k, v in os.environ.items() if k.upper() in {
        "PATH", "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL", "LD_LIBRARY_PATH",
        "SSL_CERT_FILE", "SSL_CERT_DIR", "NO_PROXY"}}
    proxy = _local_proxy()
    if proxy:
        host, port = proxy
        env["HTTPS_PROXY"] = f"http://[{host}]:{port}" if ":" in host else f"http://{host}:{port}"
    try:
        result = subprocess.run([sys.executable, "-IB", os.path.abspath(__file__), "--read"], input=payload,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout, env=env,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), check=True)
        return json.loads(result.stdout) if len(result.stdout) <= 28000 else {}
    except (OSError, ValueError, subprocess.SubprocessError):
        return {}


def enrich_sources(rows, plan, settings, *, limit=20, active=None):
    if plan.get("web_depth") != "deep":
        return rows, None
    stats = {"stage": "read", "kind": "public_document_read", "label": "读取公开原文", "status": "skipped",
             "attempted": 0, "opened": 0, "passages": 0, "citations": 0, "searches": 0, "finds": 0}
    # Redirects receive the same key-in-URL check; the disposable process needs
    # only fingerprints, not the model or search credential itself.
    fingerprints = [(len(k), sha256(k.encode()).hexdigest()) for k in
                    (getattr(settings, "api_key", ""), getattr(settings, "web_api_key", "")) if isinstance(k, str) and k]
    names = _terms(plan)
    limit = max(0, min(_MAX_DOCS, int(limit)))
    targets = {}
    if names and getattr(settings, "web_enabled", True):
        for index, row in enumerate(rows):
            if row.get("source") == "web" and row.get("kind") == "web":
                pub = _publication(row.get("url"), fingerprints)
                if pub and (pub[0] in targets or len(targets) < limit):
                    targets.setdefault(pub[0], []).append(index)
    if not targets:
        stats["note"] = "没有适合读取的已引用公开出版物。"
        return rows, stats
    deadline = time.monotonic() + _TOTAL_SECONDS
    cap = min(5*_MIB, 40*_MIB // len(targets))
    years = sorted(set(re.findall(r"(?:19|20)\d{2}", " ".join(str(plan.get(k) or "") for k in ("start_date", "end_date", "terms")))))[:8]
    output = list(rows)
    pending, running = deque(targets), {}
    with ThreadPoolExecutor(max_workers=_WORKERS, thread_name_prefix="ai-public-document") as pool:
        while True:
            if pending and (time.monotonic() >= deadline or (active is not None and not active())):
                pending.clear()
            while pending and len(running) < _WORKERS:
                url = pending.popleft()
                running[pool.submit(_run_document, url, names, years, cap, deadline, fingerprints)] = url
                stats["attempted"] += 1
            if not running:
                break
            done, _ = wait(running, return_when=FIRST_COMPLETED)
            for future in done:
                url = running.pop(future)
                try:
                    doc = future.result()
                except Exception:
                    # Failure of one independent reader must retain every search result.
                    continue
                if not doc.get("opened"):
                    continue
                stats["opened"] += 1
                quotes = doc["passages"]
                if quotes:
                    stats["passages"] += len(quotes)
                    for index in targets[url]:
                        item = dict(rows[index], passages=quotes)
                        if doc["url"] != url:
                            item["read_url"] = doc["url"]
                        output[index] = item
                        stats["citations"] += 1
    if stats["opened"] < len(targets):
        stats["status"] = "partial" if stats["opened"] else "error" if stats["attempted"] else "skipped"
        stats["note"] = "部分原文未完成读取，已保留检索摘要。"
    else:
        stats["status"] = "ok" if stats["citations"] else "empty"
        stats["note"] = f"已核对 {stats['passages']} 段相关原文。" if stats["citations"] else "已读原文中没有匹配的可用段落。"
    return output, stats


if __name__ == "__main__" and sys.argv[1:] == ["--read"]:
    try:
        _limit_memory()
        pdf_dir, job = json.loads(sys.stdin.buffer.read(16000))
        if pdf_dir:
            sys.path.insert(0, pdf_dir)
        result = _read(*job)
        sys.stdout.buffer.write(json.dumps(result, ensure_ascii=False).encode())
    except Exception:
        sys.exit(1)
