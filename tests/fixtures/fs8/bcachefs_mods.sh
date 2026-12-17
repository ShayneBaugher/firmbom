set -e
echo "modified after the first sync" > hello.txt
rm many/file_0005_*
echo "brand new file" > new1.txt
mkdir newdir
for i in 1 2 3 4 5 6; do seq 1 $((i * 700)) > newdir/f$i; done
seq 1 60000 > bigseq.txt
mv dir/sub/deep.txt dir/moved.txt
ln -s hello.txt newlink
echo patched | dd of=big.txt bs=1 seek=1000 conv=notrunc 2>/dev/null
rm -r empty_dir
mkdir burst
for i in $(seq 1 1200); do echo "burst file $i" > burst/b$i; done
dd if=/dev/zero of=last.bin bs=4096 count=1 conv=fsync 2>/dev/null
