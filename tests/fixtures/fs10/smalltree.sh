rm -rf /root/w10/srctree_small; mkdir -p /root/w10/srctree_small/d/e; cd /root/w10/srctree_small
for i in $(seq 1 30); do echo "file number $i" > d/f$i.txt; done
head -c 30000 /dev/urandom > d/e/rand.bin
ln -s d/f1.txt link1
seq 1 3000 > d/seq.txt
