import os, sys, json, time
os.environ.setdefault("OUTPUT_DIR", os.getcwd())
import discover_all_programs as d
tok = os.environ.get("INTIGRITI_TOKEN")
if not tok:
    sys.exit("INTIGRITI_TOKEN not set")
H = {"Authorization": f"Bearer {tok}", "Accept": "application/json"}
os.makedirs("/tmp/audit", exist_ok=True)
kept = "67f303d5-5c5b-44ec-a278-874f818fbc48 6f38540e-cba1-4897-a20e-0349a6734604 b1d83f6f-c8a6-4082-8a86-59aa27850d06 e0ac2c7c-c509-4afd-9c1b-ad8254e2d705 e1d4acde-4edf-4a0c-906b-1db096f134a9".split()
items = d.discover_intigriti(tok)
json.dump(items, open("/tmp/audit/int_list.json", "w"))
for p in items:
    if p.get("id") in kept:
        print("KEPT", p.get("id"), p.get("name"), "| status", (p.get("status") or {}).get("value"), "| conf", (p.get("confidentialityLevel") or {}).get("value"), "| maxBounty", (p.get("maxBounty") or {}).get("value"))
for pid in kept:
    data, err = d.fetch_json(f"https://api.intigriti.com/external/researcher/v1/programs/{pid}", H, max_retries=1)
    if err:
        print(pid, "FETCH ERR", err); continue
    roe = (data.get("rulesOfEngagement") or {}).get("content", {})
    json.dump(data, open(f"/tmp/audit/int_{pid}.json", "w"))
    doms = (data.get("domains") or {}).get("content", [])
    print(pid, "| safeHarbour", roe.get("safeHarbour"), "| automatedTooling", (roe.get("testingRequirements") or {}).get("automatedTooling"), "| domains", len(doms), "| roe_len", len(json.dumps(roe)))
    time.sleep(0.3)
