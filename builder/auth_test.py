"""Exercise the actual ARM64 packet dispatcher on the PC; no owner private key."""
import base64, json, os, struct
from pathlib import Path
from io import BytesIO
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm64_const import UC_ARM64_REG_X0 as X0, UC_ARM64_REG_SP as SP, UC_ARM64_REG_PC as PC, UC_ARM64_REG_LR as LR
from elftools.elf.elffile import ELFFile
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA1
from .build import read_public_key, sha


def test_adbd(binary_path, public_key):
    if not __debug__:
        raise ValueError('Run tests without Python -O')
    binary_path=Path(binary_path).resolve()
    binary=binary_path.read_bytes()
    elf=ELFFile(BytesIO(binary))
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    def page(n):return (n+4095)&~4095
    segments=[s for s in elf.iter_segments() if s['p_type']=='PT_LOAD']
    start=min(s['p_vaddr'] for s in segments)&~4095
    end=page(max(s['p_vaddr']+s['p_memsz'] for s in segments))
    uc.mem_map(start,end-start)
    for s in segments: uc.mem_write(s['p_vaddr'],s.data())
    symbols={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s['st_value']}
    real_key=read_public_key(public_key)
    assert bytes(uc.mem_read(symbols['trusted'],524))==real_key
    test_key=RSA.generate(2048)
    n=test_key.n
    test_blob=struct.pack('<II',64,(-pow(n,-1,2**32))%2**32)+n.to_bytes(256,'little')+pow(2,4096,n).to_bytes(256,'little')+struct.pack('<I',65537)
    uc.mem_write(symbols['trusted'],test_blob)
    base=0x4000000
    uc.mem_map(base,0x100000)
    dynamic_relocations = elf.get_section_by_name('.rela.dyn')
    if dynamic_relocations:
        for relocation in dynamic_relocations.iter_relocations():
            name = elf.get_section_by_name('.dynsym').get_symbol(relocation['r_info_sym']).name
            if name == 'stdout':
                uc.mem_write(relocation['r_offset'], struct.pack('<Q', base + 0xd000))
                uc.mem_write(base + 0xd000, struct.pack('<Q', base + 0xd100))
    packet,transport,reply,done=[base+x for x in (0x1000,0x5000,0x7000,0x9000)]
    events=[]
    entropy_ok=True
    def arg(n):return uc.reg_read(X0+n)
    def intercept(addr,fn):
     def call(uc,address,size,data):
      value=fn()
      uc.reg_write(X0,0 if value is None else value)
      uc.reg_write(PC,uc.reg_read(LR))
     uc.hook_add(UC_HOOK_CODE,call,begin=addr,end=addr)
    def reply_packet():
     cmd,typ,_,length=struct.unpack('<4I',uc.mem_read(arg(0)+24,16))
     events.append((cmd.to_bytes(4,'little').decode(),typ,bytes(uc.mem_read(arg(0)+48,length))))
    def new_packet():
     uc.mem_write(reply,bytes(4200))
     return reply
    def syscall():
     assert arg(0)==278 and arg(2)==20 and arg(3)==0
     if not entropy_ok:return 0
     uc.mem_write(arg(1),os.urandom(20))
     return 20
    def memcpy():
     uc.mem_write(arg(0),bytes(uc.mem_read(arg(1),arg(2))))
     return arg(0)
    hooks={'get_apacket':new_packet,'put_apacket':lambda:0,'send_packet':reply_packet,
           'run_transport_disconnects':lambda:0,'print_packet':lambda:0,'adb_sleep_ms':lambda:0,
           'fill_connect_data':lambda:0,'create_local_service_socket':lambda:events.append(('service',0,b''))}
    for name,fn in hooks.items():
     if name in symbols:intercept(symbols[name],fn)
    io_state = {'zero': False, 'received': bytearray(), 'input': bytearray()}
    def read_io():
        if io_state['zero']:
            io_state['zero'] = False
            return 0
        data = bytes(io_state['input'][:min(arg(2), 4096)])
        del io_state['input'][:len(data)]
        uc.mem_write(arg(1), data)
        return len(data)
    def write_io():
        if io_state['zero']:
            return 0
        size = min(arg(2), 4096)
        io_state['received'].extend(uc.mem_read(arg(1), size))
        return size
    limit_calls = []
    limit_ok = True
    def setrlimit_io():
        limit_calls.append((arg(0), bytes(uc.mem_read(arg(1), 16))))
        return 0 if limit_ok else -1
    imports={'puts':lambda:0,'printf':lambda:0,'usleep':lambda:0,'syscall':syscall,'memcpy':memcpy,
             'read':read_io, 'write':write_io, 'setrlimit':setrlimit_io, 'setvbuf':lambda:0,
             'memset':lambda:uc.mem_write(arg(0),bytes([arg(1)&255])*arg(2)) or arg(0)}
    for i,r in enumerate(elf.get_section_by_name('.rela.plt').iter_relocations()):
     name=elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name
     addr=base+0xa000+4*i
     uc.mem_write(r['r_offset'],struct.pack('<Q',addr))
     def unexpected(name=name):raise RuntimeError('Unexpected external call '+name)
     intercept(addr,imports.get(name,unexpected))
    def dispatch(cmd,typ=0,payload=b''):
     events.clear()
     uc.mem_write(packet,bytes(4200))
     uc.mem_write(packet+24,struct.pack('<6I',int.from_bytes(cmd.encode(),'little'),typ,0,len(payload),sum(payload),0)+payload)
     uc.reg_write(SP,base+0xf0000);uc.reg_write(X0,packet);uc.reg_write(X0+1,transport);uc.reg_write(LR,done)
     uc.emu_start(symbols['handle_packet'],done,count=6000000)
     assert uc.reg_read(PC)==done
     return list(events)
    def challenge():
     result=dispatch('CNXN')
     assert len(result)==1 and result[0][:2]==('AUTH',1) and len(result[0][2])==20
     return result[0][2]
    def denied():
     assert not dispatch('OPEN',1,b'shell:id\0')
    denied()
    assert not dispatch('AUTH',2,b'X'*256)
    t=challenge()
    assert not dispatch('AUTH',3,real_key)
    denied()
    foreign=RSA.generate(2048)
    class Digest:
     oid=SHA1.new().oid
     def digest(self):return t
    wrong=pkcs1_15.new(foreign).sign(Digest())
    assert dispatch('AUTH',2,wrong)[0][:2]==('AUTH',1)
    denied()
    t=challenge()
    signature=pkcs1_15.new(test_key).sign(Digest())
    assert dispatch('AUTH',2,signature)[0][0]=='CNXN'
    assert dispatch('OPEN',1,b'shell:id\0')[0][0]=='service'
    assert challenge()!=t
    denied()
    assert dispatch('AUTH',2,signature)[0][:2]==('AUTH',1)
    denied()
    entropy_ok=False
    assert not dispatch('CNXN')
    assert not dispatch('AUTH',2,signature)
    denied()
    def direct(name, *args):
        uc.reg_write(SP, base + 0xf0000)
        for i, value in enumerate(args):
            uc.reg_write(X0 + i, value)
        uc.reg_write(LR, done)
        uc.emu_start(symbols[name], done, count=6000000)
        assert uc.reg_read(PC) == done
        return uc.reg_read(X0)
    sample = bytes(range(256)) * 1024
    buf = base + 0x10000
    io_state['zero'] = True
    io_state['input'] = bytearray(sample)
    assert direct('bulk_read', 7, buf, len(sample)) == len(sample)
    assert bytes(uc.mem_read(buf, len(sample))) == sample
    assert not io_state['input']
    assert direct('bulk_write', 8, buf, len(sample)) == len(sample)
    assert bytes(io_state['received']) == sample
    io_state['zero'] = True
    assert direct('bulk_write', 8, buf, 1) & 0xffffffff == 0xffffffff
    io_state['zero'] = False
    intercept(symbols['adb_main'], lambda: 0)
    assert direct('main') == 0
    assert limit_calls == [(1, bytes([255]) * 16)]
    limit_ok = False
    assert direct('main') == 1
    result={'passed':True,'adbd_sha256':sha(binary_path),'tests':['pinned-public-key','preauth-open','unsolicited-signature','reject-key-enrollment','foreign-key','valid-signature','authorized-shell','fresh-nonce','replay-rejection','entropy-failure'],'positive_signature_identity':'disposable key in emulator RAM only','device_tested':False}
    result['tests'] += ['zero-length-usb-packet', '256KiB-partial-read-write',
                        'zero-length-write-failure', 'remove-file-size-limit', 'limit-failure-stops-startup']
    (binary_path.parent/'auth-test.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    return result
