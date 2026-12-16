import requests, re, json

r = requests.get("https://hackenproof.com/programs/pionex-app-and-api", headers={"User-Agent": "Mozilla/5.0"})
html = r.text

m = re.search(r'<script type="application/json" id="__NUXT_DATA__"[^>]*>(.*?)</script>', html, re.DOTALL)
if not m:
    m = re.search(r'id="__NUXT_DATA__"[^>]*>(.*?)</script>', html, re.DOTALL)

if not m:
    print("Still not found, dumping tag context")
    idx = html.find("__NUXT_DATA__")
    print(html[idx-200:idx+50])
else:
    raw = m.group(1)
    data = json.loads(raw)
    print("Top-level type:", type(data))
    print("Length:", len(data))
    print("First 5 elements:")
    for i, el in enumerate(data[:5]):
        print(i, repr(el)[:200])
