import httpx
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, urlunparse
from html.parser import HTMLParser
from typing import List, Dict, Any
from app.services.scope import same_origin


class LinkFormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.scripts = []
        self.forms = []
        self._current_form = None

    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        if tag == "a" and d.get("href"):
            self.links.append(d.get("href", ""))
        if tag == "script" and d.get("src"):
            self.scripts.append(d.get("src", ""))
        if tag == "form":
            self._current_form = {
                "action": d.get("action") or "",
                "method": (d.get("method") or "get").lower(),
                "enctype": (d.get("enctype") or "").lower(),
                "inputs": []
            }
            self.forms.append(self._current_form)
        if tag in ("input", "textarea", "select") and self._current_form is not None:
            name = d.get("name")
            if name:
                self._current_form["inputs"].append({
                    "name": name,
                    "type": (d.get("type") or "text").lower(),
                    "accept": d.get("accept") or "",
                })

    def handle_endtag(self, tag):
        if tag == "form":
            self._current_form = None


def extract_links(html: str, base_url: str, limit: int = 30) -> List[str]:
    out = []
    try:
        p = LinkFormParser(); p.feed(html or "")
        for href in p.links:
            href = (href or "").strip()
            if not href or href.startswith(("mailto:", "tel:", "javascript:")):
                continue
            absu = urljoin(base_url, href).split("#")[0]
            if same_origin(base_url, absu):
                out.append(absu)
    except Exception:
        pass
    seen=set(); uniq=[]
    for u in out:
        if u not in seen:
            seen.add(u); uniq.append(u)
        if len(uniq)>=limit: break
    return uniq


def extract_script_sources(html: str, base_url: str, limit: int = 20) -> List[str]:
    if limit <= 0:
        return []
    try:
        parser = LinkFormParser()
        parser.feed(html or "")
    except Exception:
        return []

    out = []
    seen = set()
    for source in parser.scripts:
        source = (source or "").strip()
        if not source or source.startswith(("data:", "javascript:", "mailto:", "tel:")):
            continue
        try:
            absolute_url = urljoin(base_url, source).split("#", 1)[0]
            parsed = urlparse(absolute_url)
        except ValueError:
            continue
        if (
            parsed.username is not None
            or parsed.password is not None
            or not same_origin(base_url, absolute_url)
            or absolute_url in seen
        ):
            continue
        seen.add(absolute_url)
        out.append(absolute_url)
        if len(out) >= max(0, limit):
            break
    return out


def extract_forms(html: str, base_url: str) -> List[Dict[str, Any]]:
    try:
        p = LinkFormParser(); p.feed(html or "")
        for f in p.forms:
            f["action"] = urljoin(base_url, f.get("action") or base_url)
        return p.forms
    except Exception:
        return []
