path = "discover_all_programs.py"
with open(path) as f:
    src = f.read()

old_func = '''def check_safe_harbor_two_layer(text, program_name):
    found, snippet = check_safe_harbor(text)
    if found:
        result = mistral_check_safe_harbor(snippet, program_name)
        if result is None:
            return "review", f"[Mistral call failed — queued for retry] {snippet[:80]}"
        if result:
            return True, f"[Mistral-confirmed safe harbor] {snippet[:80]}"
        return False, f"[Mistral did not confirm safe harbor] {snippet[:80]}"
    if not text:
        return False, None
    any_review = False
    for chunk in _chunk_text(text)[:MAX_FULLTEXT_FALLBACK_CHUNKS]:
        result = mistral_check_safe_harbor(chunk, program_name)
        if result is None:
            any_review = True
            continue
        if result:
            return True, "[Mistral-confirmed safe harbor, no regex match]"
    if any_review:
        return "review", "[Mistral call failed on full-text check — queued for retry]"
    return False, None'''

new_func = '''def mistral_check_implied_safe(text, program_name):
    if not text:
        return None
    cache_key = hashlib.sha256(("impliedsafe:" + text[:8000]).encode()).hexdigest()
    if cache_key in _MISTRAL_CACHE:
        cached = _MISTRAL_CACHE[cache_key]
        log_mistral_call(program_name, text[:200], cached.get("implied_safe"), cached["reason"] + " [CACHED]", error=None)
        return cached.get("implied_safe")
    if not MISTRAL_API_KEY:
        return None
    global _MISTRAL_QUOTA_EXHAUSTED_UNTIL, _MISTRAL_CALLS_SINCE_SAVE
    if time.time() < _MISTRAL_QUOTA_EXHAUSTED_UNTIL:
        return None
    _mistral_pace()
    prompt = (
        "You are reviewing policy text from a bug bounty program. Answer "
        "ONLY with valid JSON: "
        chr(123) + '"implied_safe": true or false, "reason": "one short sentence"' + chr(125) + "."
        "\\n\\n"
        "This program has NO explicit legal safe-harbor promise. Question: "
        "does the text still genuinely welcome security research - active "
        "public program, defined scope, rewards/thanks for valid reports, "
        "inviting language ('we welcome', 'responsible disclosure') - AND "
        "contain no hostile or threatening language ('do not test', 'we "
        "will pursue legal action', 'unauthorized access is a crime')? "
        "Answer true only if welcoming AND not hostile. Answer false if "
        "either hostile language is present, or the text is too thin/vague "
        "to judge either way.\\n\\n"
        f"Text:\\n{text[:8000]}"
    )
    body = json.dumps({
        "model": "mistral-large-latest",
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0,
        "max_tokens": 700,
    }).encode()
    req = urllib.request.Request(
        MISTRAL_URL, data=body,
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {MISTRAL_API_KEY}",
                 "User-Agent": "bug-bounty-hunter-vet/1.0"},
        method="POST",
    )
    last_err = None
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode())
            text_resp = data["choices"][0]["message"]["content"].strip().strip("`")
            if text_resp.startswith("json"):
                text_resp = text_resp[4:].strip()
            m = re.search(r'"implied_safe"\\s*:\\s*(true|false)', text_resp, re.IGNORECASE)
            if not m:
                raise ValueError(f"could not find implied_safe in response: {text_resp[:150]}")
            is_safe = m.group(1).lower() == "true"
            rm = re.search(r'"reason"\\s*:\\s*"(.*?)"\\s*}', text_resp, re.DOTALL)
            reason = rm.group(1) if rm else text_resp[:150]
            log_mistral_call(program_name, text[:200], is_safe, reason, error=None)
            _MISTRAL_CACHE[cache_key] = {"implied_safe": is_safe, "reason": reason}
            _MISTRAL_CALLS_SINCE_SAVE += 1
            if _MISTRAL_CALLS_SINCE_SAVE >= 50:
                save_mistral_cache(_MISTRAL_CACHE)
                _MISTRAL_CALLS_SINCE_SAVE = 0
            return is_safe
        except urllib.error.HTTPError as e:
            last_err = e
            if e.code == 429:
                try:
                    retry_after = e.headers.get("Retry-After") if e.headers else None
                    ra_val = float(retry_after) if retry_after is not None else None
                except (TypeError, ValueError):
                    ra_val = None
                if ra_val is not None and ra_val > 300:
                    _MISTRAL_QUOTA_EXHAUSTED_UNTIL = time.time() + ra_val
                    break
            if e.code in (503, 429) and attempt < 2:
                time.sleep(5 * (attempt + 1))
                continue
            break
        except Exception as e:
            last_err = e
            if attempt < 2:
                time.sleep(5 * (attempt + 1))
                continue
            break
    log_mistral_call(program_name, text[:200], None, None, error=str(last_err))
    return None


def check_safe_harbor_two_layer(text, program_name):
    found, snippet = check_safe_harbor(text)
    if found:
        result = mistral_check_safe_harbor(snippet, program_name)
        if result is None:
            return "review", f"[Mistral call failed — queued for retry] {snippet[:80]}", "explicit"
        if result:
            return True, f"[Mistral-confirmed safe harbor] {snippet[:80]}", "explicit"
    else:
        if not text:
            return False, None, "none"
        any_review = False
        for chunk in _chunk_text(text)[:MAX_FULLTEXT_FALLBACK_CHUNKS]:
            result = mistral_check_safe_harbor(chunk, program_name)
            if result is None:
                any_review = True
                continue
            if result:
                return True, "[Mistral-confirmed safe harbor, no regex match]", "explicit"
        if any_review:
            return "review", "[Mistral call failed on full-text check — queued for retry]", "explicit"

    implied = mistral_check_implied_safe(text, program_name)
    if implied is None:
        return "review", "[Mistral call failed on implied-safe check — queued for retry]", "implied"
    if implied:
        return True, "[Mistral-confirmed implied-safe: welcoming, no hostile language]", "implied"
    return False, None, "none"'''

assert old_func in src
src = src.replace(old_func, new_func, 1)

old_call = '''    if safe_harbor_override is not None:
        sh_ok, sh_snippet = safe_harbor_override, "[structured API safe-harbor flag]"
    else:
        sh_ok, sh_snippet = check_safe_harbor_two_layer(text, program_name)'''

new_call = '''    if safe_harbor_override is not None:
        sh_ok, sh_snippet, sh_basis = safe_harbor_override, "[structured API safe-harbor flag]", "structured"
    else:
        sh_ok, sh_snippet, sh_basis = check_safe_harbor_two_layer(text, program_name)'''

assert old_call in src, "OLD CALL SITE NOT FOUND"
src = src.replace(old_call, new_call, 1)

old_dict_line = '            "safe_harbor": sh_ok,'
new_dict_line = '            "safe_harbor": sh_ok,\n            "safe_harbor_basis": sh_basis,'
assert old_dict_line in src, "RESULT DICT LINE NOT FOUND"
src = src.replace(old_dict_line, new_dict_line, 1)

with open(path, "w") as f:
    f.write(src)

print("PATCH APPLIED SUCCESSFULLY")
