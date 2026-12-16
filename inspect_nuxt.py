import requests, re, json

r = requests.get("https://hackenproof.com/programs/pionex-app-and-api", headers={"User-Agent": "Mozilla/5.0"})
html = r.text

m = re.search(r'window\.__NUXT__\s*=\s*(.*?)</script>', html, re.DOTALL)
if not m:
    print("NUXT script tag not found, trying alt pattern")
    m = re.search(r'<script[^>]*id="__NUXT_DATA__"[^>]*>(.*?)</script>', html, re.DOTALL)

if m:
    raw = m.group(1).strip()
    print("Raw length:", len(raw))
    print("First 1000 chars:")
    print(raw[:1000])
else:
    print("No NUXT data found via regex")
    # dump anywhere __NUXT is mentioned
    idx = html.find("__NUXT")
    print(html[idx:idx+300])
