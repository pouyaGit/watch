import sqlite3, json, re, sys, urllib3, requests

db = sqlite3.connect("/root/hermes-recon/state/hermes.db")
cur = db.cursor()

programs = ['delltechnologies', 'wien', 'wien-at', 'magwien', 'gesundheitsverbund']
all_js = []
for prog in programs:
    rows = cur.execute("SELECT url, host FROM js_assets WHERE target=?", (prog,)).fetchall()
    for url, host in rows:
        all_js.append({"url": url, "host": host, "program": prog})

print(f"Total JS assets: {len(all_js)}", flush=True)

urllib3.disable_warnings()
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

dangerous_patterns = [
    (r'location\.hash[^;]{0,200}\.innerHTML', 'hash->innerHTML'),
    (r'location\.search[^;]{0,200}\.innerHTML', 'search->innerHTML'),
    (r'location\.hash[^;]{0,200}eval\(', 'hash->eval'),
    (r'location\.search[^;]{0,200}eval\(', 'search->eval'),
    (r'postMessage[^;]{0,200}\.innerHTML', 'postMessage->innerHTML'),
    (r'postMessage[^;]{0,200}eval\(', 'postMessage->eval'),
    (r'document\.write[^;]{0,100}location', 'docwrite->location'),
    (r'window\.name[^;]{0,200}\.innerHTML', 'window.name->innerHTML'),
]

candidates = []
batch_size = 100
for batch_start in range(0, len(all_js), batch_size):
    batch = all_js[batch_start:batch_start+batch_size]
    for js in batch:
        url = js["url"]
        try:
            r = requests.get(url, headers={"User-Agent": UA}, verify=False, timeout=8)
            if r.status_code != 200:
                continue
            body = r.text
            for pat, label in dangerous_patterns:
                for m in re.finditer(pat, body):
                    candidates.append({"url": url, "host": js["host"], "program": js["program"], "pattern": label, "snippet": m.group(0)[:120]})
                    break
        except Exception as e:
            pass
    print(f"  scanned {min(batch_start+batch_size, len(all_js))}/{len(all_js)}, candidates: {len(candidates)}", flush=True)

print(f"\nTotal candidates: {len(candidates)}", flush=True)
json.dump(candidates, open("/tmp/deep_xss_candidates.json","w"), indent=2)