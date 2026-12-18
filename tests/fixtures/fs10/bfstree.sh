rm -rf /root/w10/srctree_bfs; mkdir -p /root/w10/srctree_bfs; cd /root/w10/srctree_bfs
python3 - <<'EOF'
import random
r = random.Random(11)
sizes = [0, 1, 7, 100, 511, 512, 513, 1023, 1024, 1025, 4000, 8192, 20000, 33333]
for i, s in enumerate(sizes):
    open(f"file{i:02d}.bin", "wb").write(bytes(r.randrange(256) for _ in range(s)))
for i in range(25):
    open(f"t{i}.txt", "w").write(("text %d\n" % i) * (i + 1))
open("name14chars.tx", "w").write("fourteen\n")
open("a", "w").write("a\n")
EOF
