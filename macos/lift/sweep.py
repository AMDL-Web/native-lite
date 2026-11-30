def sweep(img, md, va, size, maxn=None):
    end=va+size; cur=va; out=[]
    while cur<end:
        got=0
        for i in md.disasm(img.read(cur, min(0x1000, end-cur)), cur):
            out.append(i); got+=1
            cur=i.address+i.size
            if maxn and len(out)>=maxn: return out
        if got==0: cur+=1
    return out
