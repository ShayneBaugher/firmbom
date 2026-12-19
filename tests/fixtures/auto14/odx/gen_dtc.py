"""Build somersault_dtc.pdx: the odxtools sample (MIT) with a DTC-DOP of five trouble codes added to the base variant.

usage: python gen_dtc.py somersault.pdx somersault_dtc.pdx   (the ODX text added here is written by hand from the ODX 2.2 schema)
"""
import sys
import zipfile

DTC_DOPS = """<DTC-DOPS>
         <DTC-DOP ID="somersault.DOP.dtc24" IS-VISIBLE="true">
          <SHORT-NAME>dtc24</SHORT-NAME>
          <LONG-NAME>Trouble code, 24 bit</LONG-NAME>
          <DIAG-CODED-TYPE BASE-DATA-TYPE="A_UINT32" xsi:type="STANDARD-LENGTH-TYPE">
           <BIT-LENGTH>24</BIT-LENGTH>
          </DIAG-CODED-TYPE>
          <PHYSICAL-TYPE BASE-DATA-TYPE="A_UINT32" />
          <COMPU-METHOD>
           <CATEGORY>IDENTICAL</CATEGORY>
          </COMPU-METHOD>
          <DTCS>
           <DTC ID="somersault.DTC.p0100" IS-TEMPORARY="false">
            <SHORT-NAME>airflow_sensor</SHORT-NAME>
            <TROUBLE-CODE>256</TROUBLE-CODE>
            <DISPLAY-TROUBLE-CODE>P0100</DISPLAY-TROUBLE-CODE>
            <TEXT>Mass air flow circuit</TEXT>
            <LEVEL>2</LEVEL>
           </DTC>
           <DTC ID="somersault.DTC.p0300" IS-TEMPORARY="true">
            <SHORT-NAME>misfire</SHORT-NAME>
            <TROUBLE-CODE>768</TROUBLE-CODE>
            <DISPLAY-TROUBLE-CODE>P0300</DISPLAY-TROUBLE-CODE>
            <TEXT>Random misfire detected</TEXT>
           </DTC>
           <DTC ID="somersault.DTC.u0100">
            <SHORT-NAME>lost_comm_ecm</SHORT-NAME>
            <TROUBLE-CODE>12583168</TROUBLE-CODE>
            <DISPLAY-TROUBLE-CODE>U0100</DISPLAY-TROUBLE-CODE>
            <TEXT>Lost communication with ECM</TEXT>
            <LEVEL>1</LEVEL>
           </DTC>
          </DTCS>
         </DTC-DOP>
         <DTC-DOP ID="somersault.DOP.dtc16">
          <SHORT-NAME>dtc16</SHORT-NAME>
          <DIAG-CODED-TYPE BASE-DATA-TYPE="A_UINT32" xsi:type="STANDARD-LENGTH-TYPE">
           <BIT-LENGTH>16</BIT-LENGTH>
          </DIAG-CODED-TYPE>
          <PHYSICAL-TYPE BASE-DATA-TYPE="A_UINT32" />
          <COMPU-METHOD>
           <CATEGORY>IDENTICAL</CATEGORY>
          </COMPU-METHOD>
          <DTCS>
           <DTC ID="somersault.DTC.c0035">
            <SHORT-NAME>wheel_speed_fl</SHORT-NAME>
            <TROUBLE-CODE>16437</TROUBLE-CODE>
            <TEXT>Front left wheel speed sensor</TEXT>
           </DTC>
           <DTC ID="somersault.DTC.b1000">
            <SHORT-NAME>airbag_squib</SHORT-NAME>
            <TROUBLE-CODE>45056</TROUBLE-CODE>
            <DISPLAY-TROUBLE-CODE>B1000</DISPLAY-TROUBLE-CODE>
            <TEXT>Airbag squib circuit</TEXT>
            <LEVEL>4</LEVEL>
           </DTC>
          </DTCS>
         </DTC-DOP>
        </DTC-DOPS>
        """

src, dst = sys.argv[1:3]
with zipfile.ZipFile(src) as zi, zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zo:
    for info in zi.infolist():
        data = zi.read(info.filename)
        if info.filename == "somersault.odx-d":
            t = data.decode("utf-8")
            marker = "<DIAG-DATA-DICTIONARY-SPEC>"
            i = t.index(marker) + len(marker)
            data = (t[:i] + "\n       " + DTC_DOPS + t[i:]).encode("utf-8")
        zo.writestr(info.filename, data)