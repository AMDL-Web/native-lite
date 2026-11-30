from elftools.elf.elffile import ELFFile
class Img:
    def __init__(self, path):
        self.f=open(path,'rb'); self.elf=ELFFile(self.f)
        self.segs=[]
        for s in self.elf.iter_segments():
            if s['p_type']=='PT_LOAD': self.segs.append((s['p_vaddr'], s['p_vaddr']+s['p_filesz'], s['p_offset']))
        self.syms={}
        for sec in self.elf.iter_sections():
            if sec['sh_type']=='SHT_DYNSYM' or sec['sh_type']=='SHT_SYMTAB':
                for sym in sec.iter_symbols():
                    if sym.name and sym['st_value']: self.syms[sym.name]=sym['st_value']
    def read(self, va, n):
        for a,b,off in self.segs:
            if a<=va<b:
                self.f.seek(off+(va-a)); return self.f.read(min(n,b-va))
        raise KeyError(hex(va))
