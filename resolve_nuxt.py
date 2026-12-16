import requests, re, json

def fetch_program_data(slug):
    r = requests.get(f"https://hackenproof.com/programs/{slug}", headers={"User-Agent": "Mozilla/5.0"})
    m = re.search(r'id="__NUXT_DATA__"[^>]*>(.*?)</script>', r.text, re.DOTALL)
    return json.loads(m.group(1))

def resolve(data, idx, depth=0, maxdepth=4):
    if depth > maxdepth:
        return "...(truncated)"
    val = data[idx]
    if isinstance(val, dict):
        return {k: resolve(data, v, depth+1, maxdepth) if isinstance(v, int) else v for k, v in val.items()}
    if isinstance(val, list):
        if len(val) == 2 and val[0] in ("ShallowReactive", "Reactive"):
            return resolve(data, val[1], depth+1, maxdepth)
        return [resolve(data, v, depth+1, maxdepth) if isinstance(v, int) else v for v in val]
    return val

data = fetch_program_data("pionex-app-and-api")
program = resolve(data, 5, maxdepth=3)

for k in ["state", "status", "activityStatus", "programRules", "disclosureGuidelines", "eligibilityAndCoordinateDisclosure", "scopes"]:
    print(f"--- {k} ---")
    print(json.dumps(program.get(k), indent=2)[:500])
    print()
