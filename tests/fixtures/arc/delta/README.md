# Delta and index fixtures

Built in WSL (Ubuntu 24.04) from `old.bin` (30000 seeded pseudo-random bytes, `random.Random(11)`) and `new.bin` (the
same with 10 bytes changed at 1000 and a 650-byte tail appended):

* `acme.bsdiff`: `bsdiff old.bin new.bin acme.bsdiff` (bsdiff 4.3 package, BSDIFF40 format)
* `acme.vcdiff`: `xdelta3 -e -s old.bin new.bin acme.vcdiff` (xdelta3 3.0.11)
* `acme.caibx`: `casync make acme.caibx acme.tar` (casync 2 from the Ubuntu archive; `acme.tar` is a 20480-byte tar of a
  small tree, not committed)
* `acme.caidx`: `casync make --store=acme.castr acme.caidx tree` (index of a directory; the store is not committed)
