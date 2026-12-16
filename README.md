# m0yv_yara_rule
YARA rules for Virus.M0yv (Expiro-like), a hybrid PE file infector + Office macro virus.
The ruleset detects infected PE hosts, the stage-2 payload DLLs, and infected OOXML documents
(`.docm`, `.xlsm`, ...).
File: `m0yv_public.yar` (11 rules)
## Background

M0yv spreads in two directions:

- **PE infection**: the `.reloc` section of an executable is renamed to `UPX1` and made RWX, and a
  polymorphic decryptor is placed in the `int3` padding of `.text`. Running an infected program
  starts the virus again.
- **Office infection**: three parts are added to a document:

  ```
  document.docm (ZIP)
  ├── customUI/customUI.xml      fixed 159 bytes, onLoad="OnRibbonLoad"   (trigger)
  ├── word/vbaProject.bin        compiled VBA loader                      (loader)
  └── customXml/customXml1.xml   base64 BMP/shellcode polyglot + DLL      (payload)
  ```

The stage-2 DLL contains the strings `hibridon de PE-infektilo kaj makroviruso` ("hybrid of PE
infector and macro virus") and `neniu AV-motoro skanas VBA-rutinojn` ("no AV engine scans VBA
routines").

### Office infection chain

| Stage | What happens |
|---|---|
| 0. Trigger | The user opens the document and enables content. Word loads the Ribbon and calls `OnRibbonLoad` from `customUI.xml`. `AutoOpen` and `Document_Open` are not used. |
| 1. VBA loader | The macro reads the base64 payload through `CustomXMLParts`, decodes it, and runs it in memory using `RtlMoveMemory`, `VirtualProtect` and `CreateThread`. |
| 2. Polyglot shellcode | The decoded blob is both a valid BMP (`BM` + `jmp`) and machine code. At offset `0x36`, byte `0x48` is `dec eax` on x86 and a REX prefix on x64, so the same payload selects the 32-bit or 64-bit path. |
| 3. Stage-2 DLL | The embedded DLL is stored with a PNG magic header instead of `MZ`. The shellcode repairs it and loads it. |
| 4. Spreading | The DLL infects PE files on the host and injects the three parts above into other Office documents. |

## Rules

Prefixes: `MAL_` = high-confidence detection, `HUNT_` = hunting rule (expect false positives).

| Rule | Detects | Scan target | Score |
|---|---|---|---|
| `MAL_Virus_M0yv_PE_UPX1_RWX_Section` | PE with a `UPX1` RWX section and no `UPX0` (generic infection marker) | PE files | 70 |
| `MAL_Virus_M0yv_PE64_Variant_ee107409` | Decryptor constants of one PE64 variant | PE files | 75 |
| `MAL_Virus_M0yv_PE32_Build_BD000` | Decryptor stub and loader call of the `0xBD000` build | PE files | 75 |
| `MAL_Virus_M0yv_Stage2_x64_DLL` | Stage-2 `x64.dll`, raw (PNG magic) or repaired | PE / dropped files | 85 |
| `MAL_Virus_M0yv_Stage2_x86_DLL` | Stage-2 `x86.dll`, raw (PNG magic) or repaired | PE / dropped files | 85 |
| `MAL_Virus_M0yv_Office_CustomUI_Zip` | Fixed `customUI.xml` (CRC32 `0xBBB49E00`, 159 bytes) in the ZIP central directory | **Original** OOXML file | 80 |
| `MAL_Virus_M0yv_Office_CustomXml_Payload` | Base64 BMP-wrapped shellcode loader | **Extracted** `customXml/*.xml` | 85 |
| `MAL_Virus_M0yv_Office_VBA_Loader` | Compiled VBA loader identifiers | **Extracted** `vbaProject.bin`, legacy OLE `.doc`/`.xls` | 75 |
| `MAL_Virus_M0yv_Shellcode_Decoded` | Decoded loader shellcode | Decoded payload / memory dump | 80 |
| `MAL_Virus_M0yv_Polyglot_BMP_Header` | Decoded BMP/shellcode polyglot header | Decoded payload / memory dump | 80 |
| `HUNT_Virus_M0yv_Office_Layout` | OOXML with both `customXml1.xml` and `customUI.xml` | Original OOXML file | 50 |


### Usage
Requires YARA 4.x. No external modules are used.

```bash
yara -r -w m0yv_public.yar /path/to/scan
```
