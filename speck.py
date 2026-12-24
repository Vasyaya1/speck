"""Учебный пример Speck64/128. Python 3.10+. Запуск тестов: python speck.py"""
from pathlib import Path
import secrets, hashlib, time, sys

M = 0xffffffff
def rol(x,n):
    return ((x<<n)|(x>>(32-n))) & M

def step(x,y,k):
    x = ((rol(x,24)+y)&M)^k
    return x, rol(y,3)^x

def schedule(key):
    k = key & M
    q = [(key>>s)&M for s in (32,64,96)]
    keys = [k]
    for i in range(26):
        a,k = step(q.pop(0),k,i)
        q.append(a)
        keys.append(k)
    return keys

def block(v,keys,reverse=False):
    x,y = v>>32,v&M
    if reverse:
        for k in reversed(keys):
            y = rol(y^x,29)
            x = rol(((x^k)-y)&M,8)
    else:
        for k in keys:
            x,y = step(x,y,k)
    return (x<<32)|y

def chunks(b,n):
    for i in range(0,len(b),n):
        yield int.from_bytes(b[i:i+n],'big')

def pack(x):
    return x.to_bytes(8,'big')

def dm(b):
    h = 0
    data = b+b'\x80'+bytes((7-len(b))%16)+pack(len(b)*8)
    for m in chunks(data,16):
        h ^= block(h,schedule(m))
    return pack(h)

def tag(b,key):
    def pad(n):
        return bytes(x^n for x in key)
    return dm(pad(0x5c)+dm(pad(0x36)+b))

def process(data,key,decrypt=False):
    if len(key)!=32:
        raise ValueError('Нужно ровно 32 байта ключевого материала')
    keys = schedule(int.from_bytes(key[:16],'big'))
    mac = key[16:]
    if decrypt:
        if len(data)<24 or len(data)%8 or not secrets.compare_digest(tag(data[:-8],mac),data[-8:]):
            raise ValueError('Ошибка целостности. Расшифрование отменено.')
        iv,data = data[:8],data[8:-8]
    else:
        iv = secrets.token_bytes(8)
        n = 8-len(data)%8
        data += bytes([n])*n
    prev = int.from_bytes(iv,'big')
    out = bytearray()
    for v in chunks(data,8):
        if decrypt:
            out.extend(pack(block(v,keys,True)^prev))
            prev = v
        else:
            prev = block(v^prev,keys)
            out.extend(pack(prev))
    if decrypt:
        n = out[-1]
        if not 1<=n<=8 or out[-n:]!=bytes([n])*n:
            raise ValueError('Ошибка дополнения')
        return bytes(out[:-n])
    b = iv+out
    return b+tag(b,mac)

def tests():
    k = 0x1b1a1918131211100b0a090803020100
    p = 0x3b7265747475432d
    keys = schedule(k)
    c = block(p,keys)
    assert c==0x8c6fa548454e028b and block(c,keys,True)==p
    print('Speck64/128 OK',f'{c:016X}')
    for v,w in [(p^1,k),(p,k^1)]:
        r = block(v,schedule(w))
        print(f'{r:016X}',(r^c).bit_count())
    key = secrets.token_bytes(32)
    for name,b in [('empty.bin',b''),('text.txt','Привет, Speck!'.encode()),('bytes.bin',bytes(range(256))),('test.bin',bytes(range(256))*64)]:
        Path(name).write_bytes(b)
        start = time.perf_counter()
        enc = process(Path(name).read_bytes(),key)
        Path(name+'.enc').write_bytes(enc)
        restored = process(Path(name+'.enc').read_bytes(),key,True)
        Path(name+'.dec').write_bytes(restored)
        elapsed = time.perf_counter()-start
        assert Path(name+'.dec').read_bytes()==b
        print(name,len(b),len(enc),hashlib.sha256(b).hexdigest(),round(elapsed,4))
    damaged = bytearray(enc)
    damaged[8] ^= 1
    Path('changed.enc').write_bytes(damaged)
    print('changed.enc | смещение 8 | XOR 01')
    try:
        process(Path('changed.enc').read_bytes(),key,True)
    except ValueError as err:
        print(err)
    else:
        raise AssertionError('Ошибка не обнаружена')

if __name__=='__main__':
    if len(sys.argv)==1:
        import tempfile,os
        cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as folder:
            try:
                os.chdir(folder)
                tests()
            finally:
                os.chdir(cwd)
    elif sys.argv[1]=='keygen':
        with open(sys.argv[2],'xb') as f:
            f.write(secrets.token_bytes(32))
    elif len(sys.argv)==5 and sys.argv[1] in ('enc','dec'):
        result = process(Path(sys.argv[3]).read_bytes(),Path(sys.argv[2]).read_bytes(),sys.argv[1]=='dec')
        with open(sys.argv[4],'xb') as f:
            f.write(result)
    else:
        sys.exit('python speck.py keygen KEY | enc/dec KEY INPUT OUTPUT')
