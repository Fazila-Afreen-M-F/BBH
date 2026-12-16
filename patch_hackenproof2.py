with open("discover_all_programs.py") as f:
    content = f.read()

# 1. Add fetch_text helper right after fetch_json
fetch_json_end_marker = "        except (json.JSONDecodeError, KeyError, TypeError) as e:\n            return None, f\"{type(e).__name__}: {e}\"\n"
idx = content.index(fetch_json_end_marker) + len(fetch_json_end_marker)

fetch_text_fn = '''

def fetch_text(url, headers=None, timeout=40, max_retries=5):
    req = urllib.request.Request(url, headers=headers or {})
    for attempt in range(max_retries):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode(), None
        except urllib.error.HTTPError as e:
            retryable = e.code in (403, 429) or e.code >= 500
            if retryable and attempt < max_retries - 1:
                retry_after = e.headers.get("Retry-After") if e.headers else None
                wait = float(retry_after) if retry_after else (2 ** attempt)
                log(f"[RATE LIMIT] {url} -> {e.code}, retrying in {wait}s (attempt {attempt+1}/{max_retries})")
                time.sleep(wait)
                continue
            return None, f"HTTPError {e.code}"
        except (urllib.error.URLError, socket.timeout) as e:
            if attempt < max_retries - 1:
                wait = 2 ** attempt
                log(f"[NETWORK] {url} -> {type(e).__name__}: {e}, retrying in {wait}s (attempt {attempt+1}/{max_retries})")
                time.sleep(wait)
                continue
            return None, f"{type(e).__name__}: {e}"
'''

content = content[:idx] + fetch_text_fn + content[idx:]

# 2. Replace requests.get calls in fetch_hackenproof_program and discover_hackenproof with fetch_text
old_fetch_program = '''def fetch_hackenproof_program(slug):
    try:
        resp = requests.get(
            f"https://hackenproof.com/programs/{slug}",
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"},
            timeout=20,
        )
    except Exception as e:
        return None, f"request error: {e}"
    if resp.status_code != 200:
        return None, f"HTTP {resp.status_code}"
    m = re.search(r'<script type="application/json" id="__NUXT_DATA__"[^>]*>(.*?)</script>', resp.text, re.DOTALL)'''

new_fetch_program = '''def fetch_hackenproof_program(slug):
    body, err = fetch_text(
        f"https://hackenproof.com/programs/{slug}",
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"},
        timeout=20,
    )
    if err:
        return None, err
    m = re.search(r'<script type="application/json" id="__NUXT_DATA__"[^>]*>(.*?)</script>', body, re.DOTALL)'''

assert old_fetch_program in content, "fetch_hackenproof_program block not found"
content = content.replace(old_fetch_program, new_fetch_program)

old_discover = '''def discover_hackenproof():
    try:
        resp = requests.get(
            "https://hackenproof.com/sitemap.xml",
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"},
            timeout=20,
        )
        resp.raise_for_status()
    except Exception as e:
        log(f"[HackenProof] sitemap fetch failed: {e}")
        return []
    slugs = re.findall(r"<loc>https://hackenproof\\.com/programs/([^<]+)</loc>", resp.text)'''

new_discover = '''def discover_hackenproof():
    body, err = fetch_text(
        "https://hackenproof.com/sitemap.xml",
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"},
        timeout=20,
    )
    if err:
        log(f"[HackenProof] sitemap fetch failed: {err}")
        return []
    slugs = re.findall(r"<loc>https://hackenproof\\.com/programs/([^<]+)</loc>", body)'''

assert old_discover in content, "discover_hackenproof block not found"
content = content.replace(old_discover, new_discover)

with open("discover_all_programs.py", "w") as f:
    f.write(content)

print("Patched OK, no requests dependency")
