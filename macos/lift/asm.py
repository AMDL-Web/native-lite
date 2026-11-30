import os, sys; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ldr import Img
from capstone import *
HERE = os.path.dirname(os.path.abspath(__file__))
X86_LIB = os.environ.get('X86_CORELSKD', os.path.expanduser('~/Developer/wrapper/rootfs/system/lib64/libCoreLSKD.so'))
ARM_LIB = os.environ.get('ARM_CORELSKD', os.path.join(HERE, '..', 'inkcitrus', 'native', 'macos', 'android-arm64', 'libCoreLSKD.so'))
X=Img(X86_LIB)
A=Img(ARM_LIB)
MDX=Cs(CS_ARCH_X86, CS_MODE_64); MDX.detail=True
MDA=Cs(CS_ARCH_ARM64, CS_MODE_ARM); MDA.detail=True
def dis(img, md, va, n):
    code=img.read(va, n*4*4+64)
    out=[]
    for i in md.disasm(code, va):
        out.append(i)
        if len(out)>=n: break
    return out
def show(img, md, va, n, label):
    print('=====', label, hex(va))
    for i in dis(img, md, va, n):
        print(f'{i.address:x}: {i.mnemonic} {i.op_str}')
