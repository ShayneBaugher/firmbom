# auto14 ODX fixtures

* `somersault_dtc.pdx`: `somersault.pdx` of odxtools (MIT, `examples/`; copy in `../../auto13/odx/`) with two hand-written
  DTC-DOPs (24 and 16 bit, five DTCs with display code, level, text, one `IS-TEMPORARY`) inserted into the base variant by
  `gen_dtc.py` (`python gen_dtc.py somersault.pdx somersault_dtc.pdx`).
* `odxtools_dtc.json`: odxtools 11.8 (`odxtools.load_pdx_file`) reading of that file: per layer the DTC-DOP, its coded bit length,
  and every DTC field. odxtools repeats the inherited DTC-DOPs in the two ECU variants; only the base variant declares them.