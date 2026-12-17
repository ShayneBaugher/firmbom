# Round 9 fixtures

* `swap4k.img.gz`, `swap64k.img.gz`: Linux swap areas made with util-linux `mkswap` (Debian, WSL):
  `truncate -s 1M swap4k.img; mkswap -L fbswap -U 11111111-2222-4333-8444-555555555555 swap4k.img` and
  `truncate -s 2M swap64k.img; mkswap -p 65536 -L big64 -U aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee swap64k.img`,
  then `gzip -9`. `blkid -p` on the 64 KiB area reports LABEL=big64 and the UUID above.
