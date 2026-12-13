"""Offline ABI comparison against both stock root filesystems."""
import pathlib
from elftools.elf.elffile import ELFFile

def inspect(path):
    with path.open('rb') as stream:
        elf=ELFFile(stream); needed=[]; soname=None; interp=None
        for segment in elf.iter_segments():
            if segment['p_type']=='PT_INTERP': interp=segment.get_interp_name()
            if segment['p_type']=='PT_DYNAMIC':
                for tag in segment.iter_tags():
                    if tag.entry.d_tag=='DT_NEEDED': needed.append(tag.needed)
                    if tag.entry.d_tag=='DT_SONAME': soname=tag.soname
        versions={}; section=elf.get_section_by_name('.gnu.version_r')
        if section:
            for ver,auxiliary in section.iter_versions():
                for aux in auxiliary: versions[aux['vna_other']&0x7fff]=aux.name
        section=elf.get_section_by_name('.gnu.version_d')
        if section:
            for ver,auxiliary in section.iter_versions(): versions[ver['vd_ndx']&0x7fff]=next(auxiliary).name
        symbols=elf.get_section_by_name('.dynsym'); vs=elf.get_section_by_name('.gnu.version'); exports=set(); required=[]
        if symbols:
            for index,sym in enumerate(symbols.iter_symbols()):
                if not sym.name: continue
                ndx=vs.get_symbol(index)['ndx'] if vs else None
                version=versions.get(ndx&0x7fff) if isinstance(ndx,int) else None
                if sym['st_shndx']=='SHN_UNDEF':
                    if sym['st_info']['bind']!='STB_WEAK': required.append((sym.name,version))
                else:
                    exports.add((sym.name,version));exports.add((sym.name,None))
        return dict(path=str(path),needed=needed,soname=soname,interpreter=interp,architecture=elf['e_machine'],exports=exports,required=required)

def audit(base,application):
    providers={}
    for path in base.rglob('*'):
        if not path.is_file() or path.stat().st_size<4:continue
        with path.open('rb') as f: magic=f.read(4)
        if magic!=b'\x7fELF':continue
        item=inspect(path)
        if item['soname']:providers[item['soname']]=item
    app=inspect(application);closure=[app];missing=[];seen=set()
    for item in closure:
        for name in item['needed']:
            if name in seen:continue
            seen.add(name)
            if name not in providers:missing.append(name)
            else:closure.append(providers[name])
    exported=set().union(*(item['exports'] for item in closure)); unresolved=[]
    for item in closure:
        for symbol in item['required']:
            if symbol not in exported: unresolved.append(dict(object=pathlib.Path(item['path']).name,symbol=symbol[0],version=symbol[1]))
    return dict(application=str(application),architecture=app['architecture'],needed=app['needed'],resolved_objects=[pathlib.Path(i['path']).name for i in closure[1:]],missing_libraries=missing,unresolved_required_symbols=unresolved,static_link_check_passed=not missing and not unresolved,runtime_tested=False)

