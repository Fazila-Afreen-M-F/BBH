import requests, re, json

def resolve(data, idx, depth=0, maxdepth=4):
    if depth > maxdepth:
        return "...(truncated)"
    val = data[idx]
    if isinstance(val, dict):
        return {k: resolve(data, v, depth+1, maxdepth) if isinstance(v, int) else v for k, v in val.items()}
    if isinstance(val, list):
        if len(val) == 2 and isinstance(val[0], str) and val[0] in ("ShallowReactive", "Reactive"):
            return resolve(data, val[1], depth+1, maxdepth)
        return [resolve(data, v, depth+1, maxdepth) if isinstance(v, int) else v for v in val]
    return val

r = requests.get("https://dashboard.hackenproof.com/public-bug-bounty-list", headers={"User-Agent": "Mozilla/5.0"})
m = re.search(r'id="__NUXT_DATA__"[^>]*>(.*?)</script>', r.text, re.DOTALL)
data = json.loads(m.group(1))

top = resolve(data, 2, maxdepth=2)
print(type(top))
if isinstance(top, dict):
    print(list(top.keys()))
else:
    print(str(top)[:500])
