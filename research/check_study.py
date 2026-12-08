"""Independently expand byte ownership from manually decoded header fields."""
from pathlib import Path
import base64
import collections
import hashlib
import json
import sys

ROOT=Path(__file__).resolve().parents[1]


def decode(content):
    def integer(offset,size):
        part=content[offset:offset+size]
        assert len(part)==size
        return sum(v << (8*i) for i,v in enumerate(part))
    assert content[:2]==b'MZ'
    base=integer(60,4);assert content[base:base+4]==b'PE\0\0'
    n=integer(base+6,2);optional_size=integer(base+20,2);assert integer(base+24,2)==0x20b
    assert 1<=n<=96 and optional_size>=112
    table=base+24+optional_size;assert table+40*n<=len(content)
    records=[]
    for i in range(n):
        pos=table+40*i
        name=bytes(v for v in content[pos:pos+8] if v).decode('ascii')
        records.append(dict(name=name,virtual_size=integer(pos+8,4),virtual_address=integer(pos+12,4),raw_size=integer(pos+16,4),raw_pointer=integer(pos+20,4)))
    return records


def oracle(sections,content,start,length):
    result=[]
    for address in range(start,start+length):
        matches=[s for s in sections if address in range(s['virtual_address'],s['virtual_address']+s['virtual_size'])]
        owners=sorted(s['name'] for s in matches)
        if not matches:r=dict(kind='unmapped',owners=[])
        elif len(matches)>1:r=dict(kind='ambiguous',owners=owners)
        else:
            section=matches[0];position=address-section['virtual_address']
            if position>=section['raw_size']:r=dict(kind='zero-fill',owners=owners,value=0)
            else:
                file_position=section['raw_pointer']+position
                if file_position<0 or file_position>=len(content):r=dict(kind='truncated',owners=owners)
                else:r=dict(kind='file',owners=owners,offset=file_position,value=content[file_position])
        result.append(r)
    return result


def aggregate(rows):
    summary=dict(requests=len(rows),resolved=sum(r['resolved'] for r in rows),mixed=sum(r['mixed'] for r in rows),segments=sum(len(r['segments']) for r in rows))
    for m in ['shortcut','whole']:
        counts=collections.Counter(r[m]['status'] for r in rows)
        false=sum(r[m].get('correct') is False for r in rows);correct=sum(r[m].get('correct') is True for r in rows)
        summary[m]=dict(file_claims=counts['file-claim'],false_claims=false,correct_claims=correct,abstentions=counts['abstain'],abstains_resolved=sum(r['resolved'] and r[m]['status']=='abstain' for r in rows))
    return summary


def validate(data):
    cases=json.loads((ROOT/'study/inputs.json').read_text())['cases']
    expected={(c['id'],q['id']):(c,q) for c in cases for q in c['queries']}
    assert len(data['rows'])==len(expected)==900
    seen=set();byte_checks=0
    for row in data['rows']:
        key=(row['case'],row['query']);assert key in expected and key not in seen;seen.add(key)
        c,q=expected[key];content=base64.b64decode(c['file_base64']);assert hashlib.sha256(content).hexdigest()==c['file_sha256']
        sections=decode(content);assert sections==c['sections'] and len(content)==c['file_size']
        assert row['rva']==q['rva'] and row['length']==q['length']
        truth=oracle(sections,content,q['rva'],q['length']);actual=[];cursor=q['rva']
        for s in row['segments']:
            assert s['rva']==cursor and s['length']>0
            for i in range(s['length']):
                v=dict(kind=s['kind'],owners=s['owners'])
                if s['kind']=='file':
                    off=s['offset']+i;assert 0<=off<len(content);v.update(offset=off,value=content[off])
                if s['kind']=='zero-fill':v['value']=0
                actual.append(v)
            cursor+=s['length']
        assert cursor==q['rva']+q['length'] and actual==truth,key
        byte_checks+=len(truth)
        assert row['resolved']==all(b['kind'] in ['file','zero-fill'] for b in truth)
        assert row['mixed']==(len(set(b['kind'] for b in truth))>1)
        for method in ['shortcut','whole']:
            decision=row[method];assert decision['status'] in ['file-claim','abstain']
            if decision['status']=='file-claim':
                right=all(b['kind']=='file' and b['offset']==decision['offset']+i for i,b in enumerate(truth))
                assert decision['correct']==right,(key,method)
                assert 0<=decision['offset'] and decision['offset']+q['length']<=len(content)
            if method=='whole':
                complete=all(b['kind']=='file' for b in truth)
                if complete:
                    contiguous=all(b['offset']==truth[0]['offset']+i for i,b in enumerate(truth))
                    one_owner=len({tuple(b['owners']) for b in truth})==1
                    assert (decision['status']=='file-claim')==(contiguous and one_owner),(key,'whole completeness')
                else:assert decision['status']=='abstain'
            else:
                first=next((s for s in sections if s['virtual_address']<=q['rva']<s['virtual_address']+s['virtual_size']),None)
                off=first['raw_pointer']+q['rva']-first['virtual_address'] if first else None
                claimed=off is not None and 0<=off and off+q['length']<=len(content)
                assert (decision['status']=='file-claim')==claimed
                if claimed:assert decision['offset']==off
    assert data['summary']==aggregate(data['rows'])
    for family,value in data['families'].items():assert value==aggregate([r for r in data['rows'] if cases[r['case']-1]['family']==family])
    assert set(data['families'])=={c['family'] for c in cases}
    return dict(requests=len(seen),byte_origin_checks=byte_checks,parsed_fixtures=len(cases))


if __name__=='__main__':
    path=Path(sys.argv[1]) if len(sys.argv)>1 else ROOT/'results/study.json'
    print(json.dumps(validate(json.loads(path.read_text())),indent=2))
