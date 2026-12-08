"""Read authored bytes and compare three explicit section-span policies."""
from pathlib import Path
import base64
import hashlib
import json
import struct
import sys

ROOT=Path(__file__).resolve().parents[1]


def parse_sections(content):
    if len(content)<64 or content[:2]!=b'MZ':raise ValueError('DOS header missing')
    pe=struct.unpack_from('<I',content,60)[0]
    if pe+24>len(content) or content[pe:pe+4]!=b'PE\0\0':raise ValueError('PE signature missing')
    count=struct.unpack_from('<H',content,pe+6)[0]
    size=struct.unpack_from('<H',content,pe+20)[0]
    optional=pe+24;table=optional+size
    if not 1<=count<=96 or size<112 or table+40*count>len(content):raise ValueError('Header bounds invalid')
    if struct.unpack_from('<H',content,optional)[0]!=0x20b:raise ValueError('This teaching parser supports PE32+ only')
    sections=[]
    for i in range(count):
        off=table+40*i
        name=content[off:off+8].rstrip(b'\0').decode('ascii')
        vs,va,rs,rp=struct.unpack_from('<IIII',content,off+8)
        sections.append(dict(name=name,virtual_address=va,virtual_size=vs,raw_size=rs,raw_pointer=rp))
    return sections


def shortcut(sections,content,start,length):
    for s in sections:
        if s['virtual_address']<=start<s['virtual_address']+s['virtual_size']:
            off=s['raw_pointer']+start-s['virtual_address']
            if 0<=off and off+length<=len(content):return dict(status='file-claim',offset=off)
            return dict(status='abstain')
    return dict(status='abstain')


def whole_range(sections,content,start,length):
    end=start+length
    candidates=[s for s in sections if s['virtual_address']<end and start<s['virtual_address']+s['virtual_size']]
    if len(candidates)!=1:return dict(status='abstain')
    s=candidates[0];delta=start-s['virtual_address'];off=s['raw_pointer']+delta
    if delta<0 or end>s['virtual_address']+s['virtual_size'] or delta+length>s['raw_size'] or off<0 or off+length>len(content):return dict(status='abstain')
    return dict(status='file-claim',offset=off)


def provenance(sections,content,start,length):
    end=start+length;cuts={start,end}
    for s in sections:
        v=s['virtual_address']
        for cut in [v,v+s['virtual_size'],v+s['raw_size'],v+max(0,len(content)-s['raw_pointer'])]:
            if start<cut<end:cuts.add(cut)
    points=sorted(cuts);segments=[]
    for left,right in zip(points,points[1:]):
        owners=[s for s in sections if s['virtual_address']<=left<s['virtual_address']+s['virtual_size']]
        names=sorted(s['name'] for s in owners)
        item=dict(rva=left,length=right-left,owners=names)
        if not owners:item['kind']='unmapped'
        elif len(owners)>1:item['kind']='ambiguous'
        else:
            s=owners[0];delta=left-s['virtual_address'];offset=s['raw_pointer']+delta
            if delta>=s['raw_size']:item['kind']='zero-fill'
            elif offset>=len(content) or offset<0:item['kind']='truncated'
            else:item.update(kind='file',offset=offset)
        previous=segments[-1] if segments else None
        if previous and previous['kind']==item['kind'] and previous['owners']==item['owners'] and (item['kind']!='file' or previous['offset']+previous['length']==item['offset']):previous['length']+=item['length']
        else:segments.append(item)
    return segments


def expand(segments,content):
    vector=[]
    for s in segments:
        for i in range(s['length']):
            record=dict(kind=s['kind'],owners=s['owners'])
            if s['kind']=='file':record.update(offset=s['offset']+i,value=content[s['offset']+i])
            if s['kind']=='zero-fill':record['value']=0
            vector.append(record)
    return vector


def evaluate_case(case):
    content=base64.b64decode(case['file_base64']);sections=parse_sections(content)
    assert sections==case['sections'] and hashlib.sha256(content).hexdigest()==case['file_sha256']
    rows=[]
    for q in case['queries']:
        start,length=q['rva'],q['length'];segments=provenance(sections,content,start,length)
        truth=expand(segments,content)
        row=dict(case=case['id'],query=q['id'],rva=start,length=length,segments=segments,
                 resolved=all(b['kind'] in ['file','zero-fill'] for b in truth),
                 mixed=len({b['kind'] for b in truth})>1)
        for name,policy in [('shortcut',shortcut),('whole',whole_range)]:
            decision=policy(sections,content,start,length)
            if decision['status']=='file-claim':decision['correct']=all(b['kind']=='file' and b['offset']==decision['offset']+i for i,b in enumerate(truth))
            row[name]=decision
        rows.append(row)
    return rows


def summarize(rows):
    result=dict(requests=len(rows),resolved=sum(r['resolved'] for r in rows),mixed=sum(r['mixed'] for r in rows),segments=sum(len(r['segments']) for r in rows))
    for name in ['shortcut','whole']:
        ds=[r[name] for r in rows]
        result[name]=dict(file_claims=sum(d['status']=='file-claim' for d in ds),false_claims=sum(d.get('correct') is False for d in ds),correct_claims=sum(d.get('correct') is True for d in ds),abstentions=sum(d['status']=='abstain' for d in ds),abstains_resolved=sum(r['resolved'] and r[name]['status']=='abstain' for r in rows))
    return result


def run():
    seal=json.loads((ROOT/'study/seal.json').read_text())
    for n,h in seal['sha256'].items():assert hashlib.sha256((ROOT/n).read_bytes()).hexdigest()==h,n
    cases=json.loads((ROOT/'study/inputs.json').read_text())['cases'];rows=[r for c in cases for r in evaluate_case(c)]
    return dict(scope='Authored PE-header byte fixtures under a section-only declared-span model; no loader or Ghidra execution',rows=rows,summary=summarize(rows),families={family:summarize([r for r in rows if cases[r['case']-1]['family']==family]) for family in sorted({c['family'] for c in cases})})


if __name__=='__main__':
    target=Path(sys.argv[1]) if len(sys.argv)>1 else ROOT/'results/study.json'
    if target.exists():raise FileExistsError('Refusing to replace saved results')
    result=run();data=(json.dumps(result,sort_keys=True,separators=(',',':'))+'\n').encode();target.write_bytes(data)
    print(json.dumps(result['summary'],indent=2));print('SHA256',hashlib.sha256(data).hexdigest())
