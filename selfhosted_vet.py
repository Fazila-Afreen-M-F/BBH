import html, re, time, urllib.request
import discover_all_programs as da

CLOSED = re.compile(r"program(?:me)?\s+(?:is|has been|was)\s+(?:now\s+)?(?:closed|paused|suspended|discontinued|ended)|no longer accept", re.I)

def fetch(url):
    h = dict(da._OXI_HDRS)
    h["User-Agent"] = da._OXI_UA
    with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=40) as r:
        t = r.read().decode("utf-8", "replace")
    t = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", t)
    t = re.sub(r"<[^>]+>", " ", t)
    return re.sub(r"\s+", " ", html.unescape(t)).strip()

programs = []
for line in open("selfhosted_programs.txt"):
    line = line.strip()
    if line.startswith("PROGRAM|"):
        _, name, url = line.split("|", 2)
        programs.append((name, url, []))
    elif line.startswith(("IN:", "OUT:")):
        programs[-1][2].append(line)

kept = []
for name, url, scope in programs:
    time.sleep(1)
    try:
        text = fetch(url)
        if len(text) < 500:
            print(name, "REVIEW: page text too short", len(text))
        elif CLOSED.search(text):
            print(name, "REVIEW: looks closed:", CLOSED.search(text)[0])
        elif not any(s.startswith("IN:") for s in scope):
            print(name, "DROP: no in-scope domains")
        else:
            ev = da.evaluate_policy_conditions(text, name, da.MIN_RATE_LIMIT)
            if ev["eligible"]:
                kept += scope
                print(name, "KEEP")
            else:
                print(name, "REVIEW:" if ev["needs_review"] else "DROP:", ev["reasons"])
    except Exception as e:
        print(name, "REVIEW:", type(e).__name__, e)

open("selfhosted_scope.txt", "w").write("".join(s + "\n" for s in kept))
da.save_ai_cache(da._AI_CACHE)
print("scope lines written:", len(kept))

import os, sys
if os.environ.get("DOMAINS_TXT_PATH"):
    paths = [os.path.join(da.OUTPUT_DIR, p + "_scope.txt") for p in ("hackerone", "intigriti", "yeswehack", "bugcrowd", "hackenproof", "inspectiv", "selfhosted")]
    r = da.rebuild_domains_txt(paths)
    print("domains.txt rebuild:", r)
    if not r.get("applied"):
        sys.exit(1)
