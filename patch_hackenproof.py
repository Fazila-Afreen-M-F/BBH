import re

with open("discover_all_programs.py") as f:
    content = f.read()

start_marker = "def discover_hackenproof():"
end_marker = "\ndef discover_bugcrowd():"

start_idx = content.index(start_marker)
end_idx = content.index(end_marker)

new_block = '''def _hp_deref(raw, val, depth=0, maxdepth=8):
    if depth > maxdepth or not isinstance(val, int):
        return val
    v = raw[val]
    if isinstance(v, list) and len(v) == 2 and isinstance(v[0], str) and v[0] in ("ShallowReactive", "Reactive"):
        return _hp_deref(raw, v[1], depth + 1, maxdepth)
    if isinstance(v, dict):
        return {k: _hp_deref(raw, x, depth + 1, maxdepth) for k, x in v.items()}
    if isinstance(v, list):
        return [_hp_deref(raw, x, depth + 1, maxdepth) for x in v]
    return v


def fetch_hackenproof_program(slug):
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
    m = re.search(r'<script type="application/json" id="__NUXT_DATA__"[^>]*>(.*?)</script>', resp.text, re.DOTALL)
    if not m:
        return None, "NUXT_DATA not found"
    try:
        raw = json.loads(m.group(1))
    except Exception as e:
        return None, f"JSON parse error: {e}"
    try:
        root = raw[1]
        data_obj = _hp_deref(raw, root["data"], maxdepth=1)
        program = _hp_deref(raw, data_obj["program"], maxdepth=6)
    except Exception as e:
        return None, f"NUXT_DATA shape error: {e}"
    if not isinstance(program, dict) or "state" not in program:
        return None, "unexpected program shape"
    return program, None


def discover_hackenproof():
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
    slugs = re.findall(r"<loc>https://hackenproof\\.com/programs/([^<]+)</loc>", resp.text)
    programs = [{"slug": s} for s in slugs]
    log(f"[HackenProof] discovered {len(programs)} total programs (via sitemap)")
    return programs


def vet_hackenproof_program(program, results):
    slug = program["slug"]
    data, err = fetch_hackenproof_program(slug)
    time.sleep(0.3)
    if err:
        results["skipped"].append((slug, f"fetch/parse error: {err}", 0))
        return
    if data.get("state") != "published":
        results["excluded"].append((slug, f"not open (state={data.get('state')})", 0))
        return
    activity_name = (data.get("activityStatus") or {}).get("name")
    if activity_name and activity_name != "Active":
        results["excluded"].append((slug, f"not active (status={activity_name})", 0))
        return
    if data.get("isAudit") is True:
        results["excluded"].append((slug, "audit program, not BBP", 0))
        return
    scopes = data.get("scopes", []) or []
    domains = sorted(set(
        d for s in scopes if not s.get("out_of_scope")
        for d in [extract_root_domain(s.get("target", ""))] if d
    ))
    out_domains = sorted(set(
        d for s in scopes if s.get("out_of_scope")
        for d in [extract_root_domain(s.get("target", ""))] if d
    ))
    if out_domains:
        domains = sorted(set(domains) - set(out_domains))
    domain_count = len(domains)
    id_verification_override = data.get("kycRequired")
    rules = " ".join(filter(None, [
        data.get("programRules", ""),
        data.get("focusArea", ""),
        data.get("eligibilityAndCoordinateDisclosure", ""),
        data.get("disclosureGuidelines", ""),
    ]))
    ev = evaluate_policy_conditions(rules, slug, MIN_RATE_LIMIT, id_verification_override=id_verification_override)
    if ev["hard_fail"]:
        results["excluded"].append((slug, " | ".join(ev["reasons"]), domain_count))
        return
    if ev["needs_review"]:
        results["skipped"].append((slug, " | ".join(ev["reasons"]), domain_count))
        return
    results["included"].append({
        "slug": slug,
        "bounty": True,
        "safe_harbor": True,
        "rate_limit": ev["rate_limit"][0],
        "domains": domains,
        "out_domains": out_domains,
    })


'''

content = content[:start_idx] + new_block + content[end_idx + 1:]

with open("discover_all_programs.py", "w") as f:
    f.write(content)

print("Patched OK")
