from pathlib import Path
import hashlib,json,shutil
P=Path(__file__).resolve().parent;W=P/'website';W.mkdir(exist_ok=True)
seal=json.loads((P/'study/seal.json').read_text())
obj=dict(inputs=json.loads((P/'study/inputs.json').read_text()),results=json.loads((P/'results/study.json').read_text()),hashes={**seal['sha256'],'results/study.json':hashlib.sha256((P/'results/study.json').read_bytes()).hexdigest()},sources=dict(course='https://content.cs.umass.edu/content/spring-2027-course-descriptions',specification='https://learn.microsoft.com/en-us/windows/win32/debug/pe-format',document_commit='ca8274decead49403d70ceeed4af8d4ca74eaf11'))
payload=(json.dumps(obj,separators=(',',':'))+'\n').encode();(W/'study.json').write_bytes(payload)
js=(P/'src/app.js').read_text().replace('__PAYLOAD_SHA__',hashlib.sha256(payload).hexdigest());name='app.'+hashlib.sha256(js.encode()).hexdigest()[:16]+'.js'
for f in W.glob('app.*.js'):f.unlink()
(W/name).write_text(js);(W/'index.html').write_text((P/'src/index.html').read_text().replace('__APP__',name));shutil.copy2(P/'src/style.css',W/'style.css')
(W/'404.html').write_text('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Page not found — Address Loom</title><h1>This address has no page.</h1><p><a href="/address-loom/">Return to Address Loom</a></p></html>\n')
shutil.copy2(P/'NOTICE.md',W/'NOTICE.md')
print(name,'payload bytes',len(payload),'SHA256',hashlib.sha256(payload).hexdigest())
