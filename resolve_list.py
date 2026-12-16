import requests, re, json

r = requests.get("https://dashboard.hackenproof.com/public-bug-bounty-list", headers={"User-Agent": "Mozilla/5.0"})
m = re.search(r'id="__NUXT_DATA__"[^>]*>(.*?)</script>', r.text, re.DOTALL)
data = json.loads(m.group(1))
print("Total elements:", len(data))
print(data[1])
