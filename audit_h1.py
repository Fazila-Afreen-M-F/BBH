import os, sys, base64, time
os.environ.setdefault("OUTPUT_DIR", os.getcwd())
import discover_all_programs as d
tok = os.environ.get("HACKERONE_TOKEN")
if not tok:
    sys.exit("HACKERONE_TOKEN not set")
auth = base64.b64encode(f"oxidizer:{tok}".encode()).decode()
H = {"Authorization": f"Basic {auth}", "Accept": "application/json"}
os.makedirs("/tmp/audit", exist_ok=True)
handles = "allegion dailypay_vdp expediagroup fanduel-vdp formassembly gogo_vdp mendix navient_solutions prism_vdp ro shutterfly_vdp taxwell-vdp".split()
for h in handles:
    data, err = d.fetch_json(f"https://api.hackerone.com/v1/hackers/programs/{h}", H)
    if err:
        print(h, "FETCH ERR", err); continue
    a = data.get("attributes", {})
    pol = a.get("policy", "") or ""
    open(f"/tmp/audit/{h}.txt", "w").write(pol)
    sc, se = d.fetch_hackerone_structured_scopes(h, H)
    ins = sum(1 for s in (sc or []) if s.get("asset_type") in ("URL","WILDCARD") and s.get("eligible_for_submission"))
    outs = sum(1 for s in (sc or []) if s.get("asset_type") in ("URL","WILDCARD") and s.get("eligible_for_submission") is False)
    bnty = sum(1 for s in (sc or []) if s.get("eligible_for_bounty"))
    if os.environ.get('NO_EVAL'):
        evs = 'NO_EVAL'
    else:
      try:
        ev = d.evaluate_policy_conditions(pol, h, d.MIN_RATE_LIMIT, safe_harbor_override=(True if a.get("gold_standard_safe_harbor") is True else None))
        evs = f"hard_fail={ev['hard_fail']} review={ev['needs_review']} rate={ev['rate_limit'][0]} {ev['reasons']}"
      except Exception as e:
        evs = f"EVAL ERR {e}"
    import json; json.dump(sc, open(f'/tmp/audit/{h}.scope.json','w'))
    print(f"{h} | sub={a.get('submission_state')} state={a.get('state')} offers_bounties={a.get('offers_bounties')} gsh={a.get('gold_standard_safe_harbor')} | in={ins} out={outs} bounty_assets={bnty} scope_err={se} | policy_len={len(pol)} | {evs}"[:600])
    time.sleep(0.3)
