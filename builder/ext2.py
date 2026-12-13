"""Read-only inspection of supported ext2 images; never follows symlinks."""
import pathlib, struct, stat

class Ext2:
    def __init__(self,path):
        if not __debug__:
            raise ValueError('Run the builder without Python -O')
        self.b=path.read_bytes();s=self.b[1024:2048]
        if len(s) != 1024 or s[56:58] != b'\x53\xef':
            raise ValueError('Invalid ext2 superblock')
        if struct.unpack_from('<I', s, 24)[0] > 2:
            raise ValueError('Unsupported ext2 block size')
        self.bs=1024<<struct.unpack_from('<I',s,24)[0]
        self.ipg=struct.unpack_from('<I',s,40)[0]
        self.isz=struct.unpack_from('<H',s,88)[0]
        self.total_inodes=struct.unpack_from('<I',s,0)[0]
        self.bpg=struct.unpack_from('<I',s,32)[0]
        self.first=struct.unpack_from('<I',s,20)[0]
        if (not self.ipg or self.ipg > self.bs * 8 or not self.bpg
                or self.bpg > self.bs * 8 or self.isz not in (128, 256)
                or not self.total_inodes
                or struct.unpack_from('<I', s, 4)[0] * self.bs > len(self.b)):
            raise ValueError('Invalid or truncated ext2 geometry')
        self.meta_bg=bool(struct.unpack_from('<I',s,96)[0]&16)
        self.first_meta_bg=struct.unpack_from('<I',s,260)[0]
        self.sparse_super=bool(struct.unpack_from('<I',s,100)[0]&1)
        self.gdt=(2 if self.bs==1024 else 1)*self.bs
    def descriptor(self,group):
        per=self.bs//32
        if not self.meta_bg or group<self.first_meta_bg*per:return self.gdt+32*group
        first_group=(group//per)*per
        def power(x,n):
            while x>1 and x%n==0:x//=n
            return x==1
        has_super=not self.sparse_super or first_group in [0,1] or any(power(first_group,n) for n in [3,5,7])
        block=self.first+first_group*self.bpg+int(has_super)
        return block*self.bs+(group%per)*32
    def inode(self,n):
        group,index=divmod(n-1,self.ipg);table=struct.unpack_from('<I',self.b,self.descriptor(group)+8)[0]
        off=table*self.bs+index*self.isz
        return self.b[off:off+self.isz]
    def allocated(self,n):
        group,index=divmod(n-1,self.ipg);bitmap=struct.unpack_from('<I',self.b,self.descriptor(group)+4)[0]
        return bool(self.b[bitmap*self.bs+index//8]&(1<<(index%8)))
    def blocks(self,inode):
        p=struct.unpack_from('<15I',inode,40);data=[];indirect=[];needed=(struct.unpack_from('<I',inode,4)[0]+self.bs-1)//self.bs
        def walk(block,depth):
            if len(data)>=needed:return
            if not block:
                data.extend([0]*min(needed-len(data),(self.bs//4)**depth));return
            assert block*self.bs<len(self.b)
            if not depth:data.append(block);return
            indirect.append(block)
            for child in struct.unpack_from('<'+'I'*(self.bs//4),self.b,block*self.bs):walk(child,depth-1)
        for x in p[:12]:walk(x,0)
        for depth,x in enumerate(p[12:],1):walk(x,depth)
        return data,indirect
    def contents(self,inode):
        mode=struct.unpack_from('<H',inode)[0];size=struct.unpack_from('<I',inode,4)[0]
        if stat.S_ISLNK(mode) and size<=60:return inode[40:40+size]
        blocks,_=self.blocks(inode)
        return b''.join(self.b[i*self.bs:(i+1)*self.bs] if i else bytes(self.bs) for i in blocks)[:size]
    def directory(self,n):
        content=self.contents(self.inode(n));pos=0;entries={}
        while pos+8<=len(content):
            ino,length,nlen,kind=struct.unpack_from('<IHBB',content,pos)
            assert length>=8 and length%4==0 and pos+length<=len(content)
            if ino:entries[content[pos+8:pos+8+nlen].decode('utf-8',errors='surrogateescape')]=ino
            pos+=length
        return entries
    def lookup(self,path):
        ino=2
        for part in pathlib.PurePosixPath(path).parts[1:]:ino=self.directory(ino)[part]
        return ino
