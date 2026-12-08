"""Author deterministic PE-header fixtures, without running mapping policies."""
from pathlib import Path
import base64
import hashlib
import json
import struct

ROOT=Path(__file__).resolve().parents[1]
FAMILIES=['matched','zero-tail','raw-padding','adjacent','virtual-overlap','truncated-file','shared-raw','virtual-hole']


def fixture(family,variant):
    raw=512*(variant+1)
    a=dict(name='.alpha',virtual_address=4096,virtual_size=512,raw_size=512,raw_pointer=raw)
    sections=[a]
    if family=='zero-tail':a['virtual_size']=768
    if family=='raw-padding':a['virtual_size']=384
    if family in ['adjacent','virtual-overlap','shared-raw','virtual-hole']:
        b=dict(name='.beta',virtual_address=8192,virtual_size=512,raw_size=512,raw_pointer=raw+512)
        sections.append(b)
        if family=='adjacent':a['virtual_size']=4096
        if family=='virtual-overlap':a['virtual_size']=4608
        if family=='shared-raw':b['raw_pointer']=raw
    file_size=max(s['raw_pointer']+s['raw_size'] for s in sections)
    if family=='truncated-file':file_size-=128
    # Nonzero deterministic data makes genuine zero-fill distinguishable from file bytes.
    content=bytearray((17*i+11*variant+3*FAMILIES.index(family))%251+1 for i in range(file_size))
    content[:512]=bytes(512)
    content[:2]=b'MZ'
    struct.pack_into('<I',content,0x3c,0x80)
    content[0x80:0x84]=b'PE\0\0'
    struct.pack_into('<HHIIIHH',content,0x84,0x8664,len(sections),0,0,0,240,0x22)
    optional=0x98
    struct.pack_into('<H',content,optional,0x20b)
    struct.pack_into('<Q',content,optional+24,0x140000000)
    struct.pack_into('<II',content,optional+32,4096,512)
    image_size=((max(s['virtual_address']+s['virtual_size'] for s in sections)+4095)//4096)*4096
    struct.pack_into('<II',content,optional+56,image_size,512)
    struct.pack_into('<H',content,optional+68,3)
    struct.pack_into('<I',content,optional+108,16)
    for n,s in enumerate(sections):
        offset=optional+240+40*n
        struct.pack_into('<8sIIIIIIHHI',content,offset,s['name'].encode(),s['virtual_size'],s['virtual_address'],s['raw_size'],s['raw_pointer'],0,0,0,0,0x40000040)
    starts={0}
    for s in sections:
        v=s['virtual_address'];end=v+s['virtual_size'];r=v+s['raw_size']
        starts.update([v-1,v,r-1,r,end-1,end,end+1])
    if len(sections)>1:starts.add((sections[0]['virtual_address']+sections[-1]['virtual_address'])//2)
    queries=[dict(id=i+1,rva=address,length=length) for i,(address,length) in enumerate((a,n) for a in sorted(starts) for n in [1,2,8,32])]
    return dict(family=family,variant=variant,sections=sections,file_size=file_size,
                file_sha256=hashlib.sha256(content).hexdigest(),file_base64=base64.b64encode(content).decode(),queries=queries)


if __name__=='__main__':
    cases=[]
    for family in FAMILIES:
        for variant in range(3):
            c=fixture(family,variant);c['id']=len(cases)+1;cases.append(c)
    data=dict(scope='Authored PE-header byte fixtures; section-only declared-span model, not Windows loader execution',cases=cases)
    path=ROOT/'study/inputs.json';path.parent.mkdir(exist_ok=True)
    if path.exists():raise FileExistsError('Inputs already exist')
    path.write_text(json.dumps(data,indent=2)+'\n')
    print('Authored fixtures',len(cases),'requests',sum(len(c['queries']) for c in cases))
