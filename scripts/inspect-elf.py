import struct, sys, os, re

def inspect(path):
    b = open(path, 'rb').read()
    print('==', os.path.basename(path))
    print('  size      :', len(b))
    if b[:4] != b'\x7fELF':
        print('  NOT ELF'); return
    cls, data = b[4], b[5]
    (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff,
     e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
     e_shstrndx) = struct.unpack_from('<HHIIIIIHHHHHH', b, 16)
    print('  class     :', {1: 'ELF32', 2: 'ELF64'}.get(cls, cls))
    print('  endian    :', {1: 'little', 2: 'big'}.get(data, data))
    print('  type      :', {1: 'REL', 2: 'EXEC', 3: 'DYN/PIE'}.get(e_type, e_type))
    print('  machine   :', {40: 'ARM', 183: 'AArch64', 62: 'x86-64'}.get(e_machine, e_machine))
    print('  e_flags   : 0x%x  EABI5=%s' % (e_flags, bool(e_flags & 0x05000000)))
    segs = []
    for i in range(e_phnum):
        o = e_phoff + i * e_phentsize
        t, off, va, pa, fs, ms, fl, al = struct.unpack_from('<IIIIIIII', b, o)
        segs.append(t)
    print('  segments  :', segs)
    print('  INTERP    :', 3 in segs, ' DYNAMIC:', 2 in segs)
    print('  GLIBC_ refs:', b.count(b'GLIBC_'), ' ld-linux:', b.count(b'ld-linux'))
    print('  libc.so   :', b.count(b'libc.so'))
    for s in (b'reality', b'xtls-rprx-vision', b'utls'):
        print('  contains %-18s %d' % (s.decode(), b.count(s)))

for p in sys.argv[1:]:
    inspect(p)
