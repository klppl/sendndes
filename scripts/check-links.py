#!/usr/bin/env python3
"""Check links in the repo's Markdown docs and the site HTML.

Relative links must resolve to files; #anchors must exist (GitHub slug rules for Markdown, id= for HTML).
https://github.com/klppl/sendndes/blob/main/<path> and https://klppl.github.io/sendndes/<path> are checked
against the local tree (this branch). Other http(s) links are fetched.
Usage: scripts/check-links.py . [--no-external]
"""
import html.parser, os, re, sys, urllib.request, urllib.error, glob
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.abspath(sys.argv[1])
EXTERNAL = "--no-external" not in sys.argv
GH_BLOB = re.compile(r"^https://github\.com/klppl/sendndes/(?:blob|tree)/main/(.*)$")
SITE = re.compile(r"^https://klppl\.github\.io/sendndes/(.*)$")

def slug(text):
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = text.replace("`", "").strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")

_anchor_cache = {}
def anchors(path):
    if path in _anchor_cache: return _anchor_cache[path]
    out = set()
    try: src = open(path, encoding="utf-8").read()
    except (IsADirectoryError, FileNotFoundError, UnicodeDecodeError): _anchor_cache[path] = out; return out
    if path.endswith(".md"):
        seen = {}
        in_code = False
        for line in src.splitlines():
            if line.startswith("```"): in_code = not in_code; continue
            m = None if in_code else re.match(r"^#{1,6}\s+(.*?)\s*#*\s*$", line)
            if m:
                s = slug(m.group(1)); n = seen.get(s, 0); seen[s] = n + 1
                out.add(s if n == 0 else f"{s}-{n}")
        out |= set(re.findall(r'<a\s+(?:name|id)="([^"]+)"', src))
    else:
        out |= set(re.findall(r'\sid="([^"]+)"', src))
    _anchor_cache[path] = out
    return out

def local_target(base_file, target, site_mode=False):
    path, _, frag = target.partition("#")
    if path == "": full = base_file
    elif path.startswith("/sendndes/"): full = os.path.join(ROOT, "docs", path[len("/sendndes/"):])
    else: full = os.path.normpath(os.path.join(os.path.dirname(base_file), path))
    if os.path.isdir(full):
        idx = os.path.join(full, "index.html")
        if site_mode or os.path.exists(idx) and not os.path.exists(os.path.join(full, "README.md")):
            if os.path.exists(idx): full = idx
    return full, frag

problems, externals = [], {}

def check(src_file, target, site_mode):
    if target.startswith(("mailto:", "data:", "javascript:")): return
    m = GH_BLOB.match(target)
    if m: target_local = os.path.join(ROOT, m.group(1)); return check_local(src_file, target_local, target, False)
    m = SITE.match(target)
    if m: return check_local(src_file, os.path.join(ROOT, "docs", m.group(1)), target, True)
    if target.startswith(("http://", "https://")):
        externals.setdefault(target.split("#")[0], []).append(src_file); return
    full, frag = local_target(src_file, target, site_mode)
    report(src_file, target, full, frag)

def check_local(src_file, joined, original, site_mode):
    path, _, frag = joined.partition("#")
    if site_mode and (path.endswith("/") or os.path.isdir(path)): path = os.path.join(path, "index.html")
    report(src_file, original, os.path.normpath(path), frag)

def report(src_file, target, full, frag):
    rel = os.path.relpath(src_file, ROOT)
    if not os.path.exists(full):
        problems.append(f"{rel}: missing file  {target}"); return
    if frag and not os.path.isdir(full) and full.endswith((".md", ".html")):
        if frag not in anchors(full):
            problems.append(f"{rel}: missing anchor #{frag}  in {os.path.relpath(full, ROOT)}  ({target})")

class Links(html.parser.HTMLParser):
    def __init__(self): super().__init__(); self.links = []
    def handle_starttag(self, tag, attrs):
        for k, v in attrs:
            if k in ("href", "src") and v and not (tag == "link" and dict(attrs).get("rel") == "preconnect"):
                self.links.append(v)

md_files = [f for f in ["README.md", "CONTRIBUTING.md", "SECURITY.md", "THIRD_PARTY_NOTICES.md"]] + \
    sorted(os.path.relpath(p, ROOT) for p in glob.glob(os.path.join(ROOT, "docs", "**", "*.md"), recursive=True)) + \
    [".github/ISSUE_TEMPLATE/config.yml", ".github/ISSUE_TEMPLATE/bug_report.yml", ".github/ISSUE_TEMPLATE/feature_request.yml"]
for rel in md_files:
    f = os.path.join(ROOT, rel); src = open(f, encoding="utf-8").read()
    src_nocode = re.sub(r"```.*?```", "", src, flags=re.S)
    for t in re.findall(r"\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)", src_nocode): check(f, t, False)
    for t in re.findall(r'(?:href|src)="([^"]+)"', src_nocode): check(f, t, False)
    for t in re.findall(r"url: (https?://\S+)", src): check(f, t, False)
    for t in re.findall(r"\((https?://[^)\s]+)\)", src): pass

for f in sorted(glob.glob(os.path.join(ROOT, "docs", "**", "*.html"), recursive=True)):
    p = Links(); p.feed(open(f, encoding="utf-8").read())
    for t in p.links: check(f, t, True)

def fetch(url):
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "linkcheck/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r: return url, r.status
    except urllib.error.HTTPError as e: return url, e.code
    except Exception as e: return url, f"ERR {type(e).__name__}"

if EXTERNAL:
    with ThreadPoolExecutor(8) as ex:
        for url, st in ex.map(fetch, sorted(externals)):
            if not (isinstance(st, int) and st < 400):
                problems.append(f"external {st}: {url}  (from {', '.join(sorted({os.path.relpath(s, ROOT) for s in externals[url]}))})")

print(f"checked {len(md_files)} markdown/yaml files, {len(glob.glob(os.path.join(ROOT, 'docs', '**', '*.html'), recursive=True))} html files, {len(externals)} external urls")
print("\n".join(problems) if problems else "no problems")
sys.exit(1 if problems else 0)
