rm -rf /root/w10/srctree_rle; mkdir -p /root/w10/srctree_rle/d; cd /root/w10/srctree_rle
head -c 300000 /dev/zero > zeros.bin
python3 - <<'EOF'
import random
r = random.Random(4)
open("text.txt", "wb").write(b"line of text\n" * 3000)
open("mixed.bin", "wb").write(b"".join(bytes(r.randrange(256) for _ in range(r.randrange(10, 200))) + bytes(r.randrange(20, 3000)) for _ in range(60)))
open("rand.bin", "wb").write(bytes(r.randrange(256) for _ in range(20000)))
open("d/ones.bin", "wb").write(b"\xff" * 70000 + b"abc" * 5000)
open("d/seq.txt", "w").write("".join("%d\n" % i for i in range(1, 6000)))
f = open("sparse.bin", "wb"); f.seek(1500000); f.write(b"tail" * 1000); f.close()
EOF
