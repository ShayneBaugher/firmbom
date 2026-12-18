cd /root/w10; OUT=/mnt/d/firmbom-work/u10/dl/fs/erofs; mkdir -p $OUT
T=/mnt/d/firmbom-work/u10/dl/fs/mktree.py
python3 $T manifest /root/w10/srctree_small $OUT/chunk_small.json
rm -f $OUT/chunk_small.img; mkfs.erofs --chunksize=4096 $OUT/chunk_small.img /root/w10/srctree_small 2>&1 | tail -1
rm -f $OUT/chunk_8k.img; mkfs.erofs --chunksize=8192 $OUT/chunk_8k.img /root/w10/srctree_small 2>&1 | tail -1
ls -la $OUT
