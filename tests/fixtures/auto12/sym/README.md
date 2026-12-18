# sym fixtures

Public test files copied from the cantools repository (`tests/files/sym/`, MIT, https://github.com/cantools/cantools).
`symref.json` is cantools' own reading of those files (messages: name, frame id, length, extended flag, signal names),
produced in WSL with `symref.py` (`python symref.py <dir> symref.json`, cantools from pip, see the parent README).
Files cantools refuses (not in this directory) carry an `error` entry in the JSON.
