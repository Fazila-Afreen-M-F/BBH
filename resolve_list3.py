import requests, re, json

def resolve(data, idx, depth=0, maxdepth=6):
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

top = resolve(data, 2, maxdepth=1)
key_idx = None
for i, el in enumerate(data):
    if el == 'programs-api-bounty':
        key_idx = i
        break
print("key at index:", key_idx)

# find the dict that has 'programs-api-bounty' as a key mapping to a value index
parent = resolve(data, 2, maxdepth=1)
val_idx = None
top_raw = data[2]
if isinstance(top_raw, dict):
    val_idx = top_raw.get('programs-api-bounty')
print("value index for programs-api-bounty:", val_idx)

result = resolve(data, val_idx, maxdepth=3)
print(type(result))
if isinstance(result, dict):
    print(list(result.keys()))
elif isinstance(result, list):
    print("list length:", len(result))
    print(result[:2])
else:
    print(str(result)[:500])
