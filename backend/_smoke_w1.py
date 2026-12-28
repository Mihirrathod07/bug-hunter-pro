import os, time, sys
os.environ["DATABASE_URL"]="sqlite:///./test_w1.db"
os.environ["REPORTS_DIR"]="./test_reports_w1"
try: os.remove("test_w1.db")
except: pass
for m in list(sys.modules):
    if m.startswith("app."): del sys.modules[m]
from fastapi.testclient import TestClient
from app.main import app
with TestClient(app) as c:
    p=c.post("/api/v1/projects/", json={"name":"Lab","client_name":"","description":""}).json()
    t=c.post(f"/api/v1/projects/{p['id']}/targets", json={"name":"JS","base_url":"http://127.0.0.1:3000","allow_out_of_scope":True}).json()
    s=c.post(f"/api/v1/projects/{p['id']}/scans", json={"target_id":t["id"],"scan_type":"web","profile":"safe","config":{"scope":{"include_paths":["/"],"exclude_paths":[]},"crawl":{"max_pages":15}}}).json()
    sid=s["id"]; out=None
    for _ in range(90):
        out=c.get(f"/api/v1/projects/{p['id']}/scans/{sid}").json()
        if out["status"] in ("completed","failed"): break
        time.sleep(1)
    print(out["status"], "progress=",out["progress"], "pages=",out["pages_scanned"], "endpoints=",out["endpoints_found"], "findings=",out["findings_count"])
    print((out.get("summary") or "")[:180])
    eps=c.get(f"/api/v1/projects/{p['id']}/scans/{sid}/endpoints").json(); print("eps",len(eps))
    f=c.get(f"/api/v1/findings/?scan_id={sid}").json()
    cats={}
    for x in f: cats[x["category"]]=cats.get(x["category"],0)+1
    print("cats",sorted(cats.items(), key=lambda x:-x[1])[:8])
