# eng11 fixtures

All images are gzip -9n of a sparse file written with the reference tool in WSL (Debian 12, `exfatprogs 1.2.2`,
`btrfs-progs v6.6.3`).

* `empty8m.exfat.gz`: `truncate -s 8M e.exfat; mkfs.exfat -q -c 512 e.exfat` (an empty volume: nothing to list).
* `btrfs_raid1_a.img.gz`, `btrfs_raid1_b.img.gz`: `truncate -s 128M b1.img; truncate -s 128M b2.img;
  mkfs.btrfs -f -M -d raid1 -m raid1 -L acme-pool b1.img b2.img` (devices 1 and 2 of one two-device filesystem).
  The tests keep the first 4 MiB of each when a scan is run (the superblocks sit at 64 KiB).
* `btrfs_single.img.gz`: `truncate -s 20M c1.img; mkfs.btrfs -f -M -L solo c1.img` (a one-device filesystem, never joined).
