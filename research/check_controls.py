"""Known cases, altered fixtures, planted corruptions and exact replay."""
from pathlib import Path
import base64
import copy
import hashlib
import json
import struct
from check_study import validate
from run_study import run, evaluate_case, provenance, parse_sections

ROOT=Path(__file__).resolve().parents[1]
cohort=json.loads((ROOT/'study/inputs.json').read_text())['cases']
saved=json.loads((ROOT/'results/study.json').read_text())


def simple(case,address,length):
    b=base64.b64decode(case['file_base64'])
    return provenance(parse_sections(b),b,address,length)


assert simple(cohort[0],4096,1)==[dict(rva=4096,length=1,kind='file',owners=['.alpha'],offset=512)]
assert [s['kind'] for s in simple(cohort[6],4479,2)]==['file','unmapped']
assert simple(cohort[3],4608,2)==[dict(rva=4608,length=2,kind='zero-fill',owners=['.alpha'])]
assert simple(cohort[9],8190,4)==[dict(rva=8190,length=2,kind='zero-fill',owners=['.alpha']),dict(rva=8192,length=2,kind='file',owners=['.beta'],offset=1024)]
assert simple(cohort[12],8192,1)[0]['kind']=='ambiguous'
assert simple(cohort[15],4490,1)[0]['kind']=='truncated'
assert simple(cohort[18],8192,1)[0]['offset']==512
assert simple(cohort[21],6144,1)[0]['kind']=='unmapped'


def mutate_fixture(c,kind):
    c=copy.deepcopy(c);content=bytearray(base64.b64decode(c['file_base64']));table=392
    if kind=='reverse':c['sections'].reverse()
    if kind=='raw':
        content=content[:512]+bytes(512)+content[512:]
        for s in c['sections']:s['raw_pointer']+=512
    if kind=='virtual':
        for s in c['sections']:s['virtual_address']+=4096
        for q in c['queries']:q['rva']+=4096
    for i,s in enumerate(c['sections']):
        struct.pack_into('<8sIIIIIIHHI',content,table+i*40,s['name'].encode(),s['virtual_size'],s['virtual_address'],s['raw_size'],s['raw_pointer'],0,0,0,0,0x40000040)
    c.update(file_base64=base64.b64encode(content).decode(),file_size=len(content),file_sha256=hashlib.sha256(content).hexdigest())
    return c


invariances={};shortcut_order_changes=0
for kind in ['reverse','raw','virtual']:
    count=0
    for c in cohort:
        original=evaluate_case(c);altered=evaluate_case(mutate_fixture(c,kind))
        for a,b in zip(original,altered):
            if kind=='raw':
                for s in b['segments']:
                    if 'offset' in s:s['offset']-=512
                for m in ['shortcut','whole']:
                    if 'offset' in b[m]:b[m]['offset']-=512
            if kind=='virtual':
                b['rva']-=4096
                for s in b['segments']:s['rva']-=4096
            assert a['segments']==b['segments'] and a['whole']==b['whole'] and a['resolved']==b['resolved'] and a['mixed']==b['mixed']
            if kind=='reverse':shortcut_order_changes+=a['shortcut']!=b['shortcut']
            else:assert a['shortcut']==b['shortcut']
            count+=1
    invariances[kind]=count

rejected=[]
for corruption in ['origin','offset','claim','summary','duplicate','length']:
    d=copy.deepcopy(saved)
    if corruption=='origin':d['rows'][0]['segments'][0]['kind']='zero-fill'
    if corruption=='offset':
        next(s for r in d['rows'] for s in r['segments'] if s['kind']=='file')['offset']+=1
    if corruption=='claim':next(r for r in d['rows'] if r['shortcut'].get('correct') is False)['shortcut']['correct']=True
    if corruption=='summary':d['summary']['shortcut']['false_claims']+=1
    if corruption=='duplicate':d['rows'][1]=copy.deepcopy(d['rows'][0])
    if corruption=='length':d['rows'][0]['segments'][0]['length']+=1
    try:validate(d)
    except (AssertionError,KeyError,IndexError):rejected.append(corruption)
    else:raise AssertionError('Corruption accepted: '+corruption)

content=base64.b64decode(cohort[0]['file_base64']);invalid=0
for bad in [content[:60],content[:400],b'NO'+content[2:]]:
    try:parse_sections(bad)
    except ValueError:invalid+=1
    else:raise AssertionError('Invalid header accepted')
reverse=copy.deepcopy(saved);reverse['rows'].reverse();validate(reverse)
replay=(json.dumps(run(),sort_keys=True,separators=(',',':'))+'\n').encode()
assert replay==(ROOT/'results/study.json').read_bytes()
print(json.dumps(dict(known_answers=8,invariances=invariances,shortcut_section_order_changes=shortcut_order_changes,rejected_corruptions=rejected,invalid_headers_rejected=invalid,reordered_requests=900,byte_identical_replay=True,result_sha256=hashlib.sha256(replay).hexdigest()),indent=2))
