import os, time
os.environ['DATABASE_URL']='sqlite:///./test_w0.db'
os.environ['REPORTS_DIR']='./test_reports_w0'
try: os.remove('test_w0.db')
except: pass
for m in list(__import__('sys').modules):
    if m.startswith('app.'):
        del __import__('sys').modules[m]
from fastapi.testclient import TestClient
from app.main import app

with TestClient(app) as client:
    r = client.post('/api/v1/projects/', json={'name':'Juice Shop Lab','client_name':'Local','description':'local lab'})
    assert r.status_code==200, r.text
    pid=r.json()['id']
    r = client.post(f'/api/v1/projects/{pid}/targets', json={'name':'Juice Shop','base_url':'http://127.0.0.1:3000','allow_out_of_scope':True})
    assert r.status_code==200, r.text
    tid=r.json()['id']
    r = client.post(f'/api/v1/projects/{pid}/scans', json={'target_id':tid,'scan_type':'web','profile':'safe'})
    assert r.status_code==200, r.text
    scan_id=r.json()['id']
    s=None
    for i in range(60):
        s=client.get(f'/api/v1/projects/{pid}/scans/{scan_id}').json()
        if s['status'] in ('completed','failed'): break
        time.sleep(1)
    print('status=', s['status'])
    print('progress=', s.get('progress'))
    print('pages_scanned=', s.get('pages_scanned'))
    print('endpoints_found=', s.get('endpoints_found'))
    print('findings=', s['findings_count'])
    print('summary=', (s.get('summary') or '')[:160])
    print('error=', (s.get('error') or '')[:200])
    logs=client.get(f'/api/v1/projects/{pid}/scans/{scan_id}/logs').json()
    print('logs=', len(logs))
    for l in logs[:5]: print(' log:', l['level'], l['message'][:100])
    eps=client.get(f'/api/v1/projects/{pid}/scans/{scan_id}/endpoints').json()
    print('endpoints=', len(eps))
    fs=client.get(f'/api/v1/findings/?scan_id={scan_id}').json()
    print('findings_api=', len(fs))
    for f in fs[:5]: print(' f:', f['severity'], f['title'][:70])
    rp=client.get(f'/api/v1/reports/scan/{scan_id}/pdf')
    print('pdf=', rp.status_code, len(rp.content))
