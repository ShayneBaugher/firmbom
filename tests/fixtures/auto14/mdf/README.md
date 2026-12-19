# auto14 MDF 4 fixtures

`vlsd_4.10.mf4` and `vlsd_4.20.mf4`: written by asammdf 8.8.35 (Python 3.12, WSL venv) with `gen_vlsd.py`: one channel group of
7 records holding a master channel, a text channel (`TextCh`), a byte-array channel (`Blob`, latin-1) and an int32 `Cnt`.
asammdf stores the two string-typed channels as variable-length (VLSD) channels whose values live in `##SD` blocks (every
entry padded to 300 bytes because the arrays are `S300`). asammdf reads both files back as 7 samples per channel.