/*
   Virus.M0yv (Expiro-like) - hybrid PE file infector + Office macro virus
   Detection rules for infected PE hosts, stage-2 payload DLLs and infected OOXML documents.

   Rule prefixes:
     MAL_   high-confidence detection
     HUNT_  hunting rule, expect false positives, review hits manually

   Notes:
     - Office rules marked "extracted part" must be run against parts extracted from the OOXML
       ZIP (customXml/*.xml, vbaProject.bin); the ZIP container compresses them.
     - Rules marked "decoded" match the decoded payload / memory, not files at rest.

   Author : @thanhnd993
   License: Detection Rule License (DRL) 1.1 - https://github.com/Neo23x0/signature-base/blob/master/LICENSE
*/

/* ===================== Infected PE hosts ===================== */

rule MAL_Virus_M0yv_PE_UPX1_RWX_Section
{
    meta:
        description = "Virus.M0yv infection marker: PE section named UPX1 with RWX flags (0xE0000040) but no UPX0 section (not a real UPX-packed file)"
        author = "@thanhnd993"
        date = "2026-12-13"
        family = "Virus.M0yv"
        score = 70
        license = "DRL 1.1"
    condition:
        uint16(0) == 0x5A4D and
        for any i in (0..uint16(uint32(0x3C)+6)-1) : (
            uint32(uint32(0x3C)+24+uint16(uint32(0x3C)+20)+i*40) == 0x31585055 and      // "UPX1"
            uint32(uint32(0x3C)+24+uint16(uint32(0x3C)+20)+i*40+36) == 0xE0000040       // RWX
        ) and
        not for any j in (0..uint16(uint32(0x3C)+6)-1) : (
            uint32(uint32(0x3C)+24+uint16(uint32(0x3C)+20)+j*40) == 0x30585055          // "UPX0"
        )
}

rule MAL_Virus_M0yv_PE64_Variant_ee107409
{
    meta:
        description = "PE64 infected by Virus.M0yv: decryptor constants placed in .text int3 padding (variant-specific, the decryptor is polymorphic)"
        author = "@thanhnd993"
        date = "2026-12-13"
        family = "Virus.M0yv"
        hash = "ee10740963f026954e3fad3881a00fa36f77d56fabd21cf7478ded1a24059b8d"
        score = 75
        license = "DRL 1.1"
    strings:
        $dec1 = { 81 2F 1F D3 48 30 }                 // sub dword [r15],0x3048D31F
        $dec2 = { 66 41 81 47 04 BA 07 }              // add word [r15+4],0x7BA
        $dec3 = { 80 AF 06 00 00 00 1A }              // sub byte [r15+6],0x1A
        $dec4 = { 81 AF 08 00 00 00 63 CF }           // sub word [r15+8],0xCF63
        $dec5 = { 81 47 0A D6 7F EB 33 }              // add dword [r15+0xA],0x33EB7FD6
        $cnt  = { 81 FA 06 E0 0B 00 }                 // cmp r10,0xBE006
    condition:
        uint16(0) == 0x5A4D and uint16(uint32(0x3C)+4) == 0x8664 and
        filesize < 20MB and 4 of them
}

rule MAL_Virus_M0yv_PE32_Build_BD000
{
    meta:
        description = "PE32 infected by Virus.M0yv: scattered decryptor stub and loader call (build with body size 0xBD000, loader offset 0x61938)"
        author = "@thanhnd993"
        date = "2026-12-13"
        family = "Virus.M0yv"
        hash = "731e40e5bae0fe9ba05368d5c004b605c0c9af55112db801cf7c9e49133235f6"
        score = 75
        license = "DRL 1.1"
    strings:
        $cmp  = { 81 FF 00 D0 0B 00 }                 // cmp edi, 0xBD000
        $sub  = { 81 E8 00 D0 0B 00 }                 // sub eax, 0xBD000
        $call = { 81 C0 38 19 06 00 FF D0 }           // add eax, 0x61938 ; call eax
        $base = { 8B 44 24 10 81 C0 ?? ?? ?? 00 E9 }  // mov eax,[esp+10h]; add eax,imm; jmp
        $loop = { 31 FF 80 28 ?? 80 68 01 ?? }        // xor edi,edi; sub byte [eax],x; sub byte [eax+1],y
    condition:
        uint16(0) == 0x5A4D and uint16(uint32(0x3C)+4) == 0x014C and 4 of them
}

/* ===================== Stage-2 payload DLLs ===================== */

rule MAL_Virus_M0yv_Stage2_x64_DLL
{
    meta:
        description = "Virus.M0yv stage-2 x64.dll, raw (PNG magic header) or repaired PE"
        author = "@thanhnd993"
        date = "2026-12-13"
        family = "Virus.M0yv"
        imphash = "6f7e39e21c64a2f0104ab5a2b1b5eb94"
        score = 85
        license = "DRL 1.1"
    strings:
        $m1 = "11882211A22112spiritofcode121183" ascii
        $m2 = "<M0YV>" ascii
        $m3 = "FuckIndustry" ascii
        $m4 = "hibridon de PE-infektilo kaj makroviruso" ascii
        $o1 = "onLoad=\"OnRibbonLoad\"" ascii
        $o2 = "customXml/customXml1.xml" ascii
        $o3 = "For Each part In %slf%.CustomXMLParts" ascii
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x474E5089) and
        (2 of ($m*) or (1 of ($m*) and 2 of ($o*)))
}

rule MAL_Virus_M0yv_Stage2_x86_DLL
{
    meta:
        description = "Virus.M0yv stage-2 x86.dll (32-bit) carried inside the Office payload, raw (PNG magic header) or repaired PE"
        author = "@thanhnd993"
        date = "2026-12-15"
        family = "Virus.M0yv"
        hash = "828f8321e205e6cef0aa10e5d106fb6bc917fd4b899fae4f14c071c6244039de"
        imphash = "37daca13472e8f80cfb84cef62560e59"
        score = 85
        license = "DRL 1.1"
    strings:
        $n  = "x86.dll" ascii
        $m1 = "<M0YV>" ascii
        $m2 = "spiritofcode" ascii
        $e  = "neniu AV-motoro skanas VBA-rutinojn" ascii
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x474E5089) and $n and 2 of ($m1, $m2, $e)
}

/* ===================== Infected Office documents ===================== */

rule MAL_Virus_M0yv_Office_CustomUI_Zip
{
    meta:
        description = "OOXML document containing the fixed 159-byte M0yv customUI.xml (onLoad=OnRibbonLoad), matched via ZIP central directory CRC32 0xBBB49E00 + size; survives Word re-save. Scan the original file."
        author = "@thanhnd993"
        date = "2026-12-15"
        family = "Virus.M0yv"
        score = 80
        license = "DRL 1.1"
    strings:
        // central directory entry: CRC32 0xBBB49E00, uncompressed size 0x9F, name "customUI/customUI.xml"
        // vbaProject.bin is not required: infected documents without a VBA part have been observed
        $cd = { 50 4B 01 02 [12] 00 9E B4 BB [4] 9F 00 00 00 15 00 [16] 63 75 73 74 6F 6D 55 49 2F 63 75 73 74 6F 6D 55 49 2E 78 6D 6C }
    condition:
        uint32(0) == 0x04034B50 and $cd
}

rule MAL_Virus_M0yv_Office_CustomXml_Payload
{
    meta:
        description = "M0yv Office infection: base64, BMP-wrapped shellcode loader stored in a customXml part. Scan the extracted customXml/*.xml part."
        author = "@thanhnd993"
        date = "2026-12-13"
        family = "Virus.M0yv"
        score = 85
        license = "DRL 1.1"
    strings:
        $b64_sc = "kJDMwzHASJCFwHQi6AAAAABbg+tHuJAAAAAB2InBg8EMSIsJ/8CJwgHKUP/Sw1NIieNIg+wgSIPk8EiNDRkAAABIichIg8AUSDHSixBIichIAdD/0EiJ3FvD"
        $bmp = "Qk3"
    condition:
        $b64_sc and $bmp in (0..64)
}

rule MAL_Virus_M0yv_Office_VBA_Loader
{
    meta:
        description = "vbaProject.bin with the compiled M0yv loader (OnRibbonLoad -> CustomXMLParts -> RtlMoveMemory/VirtualProtect/CreateThread). Scan the extracted vbaProject.bin or legacy OLE documents."
        author = "@thanhnd993"
        date = "2026-12-15"
        family = "Virus.M0yv"
        score = 75
        license = "DRL 1.1"
    strings:
        $a = "OnRibbonLoad" ascii
        $b = "CustomXMLParts" ascii
        $c = "IRibbonUI" ascii
        $d = "lpmemptress" ascii
        $e = "RtlMoveMemory" ascii
        $f = "CreateThread" ascii
        $g = "VirtualProtect" ascii
    condition:
        uint32(0) == 0xE011CFD0 and 6 of them
}

rule MAL_Virus_M0yv_Shellcode_Decoded
{
    meta:
        description = "M0yv Office loader shellcode (decoded BMP payload or memory)"
        author = "@thanhnd993"
        date = "2026-12-13"
        family = "Virus.M0yv"
        score = 80
        license = "DRL 1.1"
    strings:
        $sc = { 90 90 CC C3 31 C0 48 90 85 C0 74 22 E8 00 00 00 00 5B 83 EB 47 B8 90 00 00 00 01 D8 89 C1 83 C1 0C 48 8B 09 }
    condition:
        $sc
}

rule MAL_Virus_M0yv_Polyglot_BMP_Header
{
    meta:
        description = "Decoded M0yv BMP/shellcode polyglot: 'BM' + jmp, x86/x64 branch via 0x48 (dec eax / REX prefix) at offset 0x36 (decoded payload or memory)"
        author = "@thanhnd993"
        date = "2026-12-15"
        family = "Virus.M0yv"
        score = 80
        license = "DRL 1.1"
    strings:
        $h = { 42 4D EB 36 }
        $p = { 90 90 CC C3 31 C0 48 90 85 C0 74 22 E8 00 00 00 00 5B 83 EB 47 }
    condition:
        $h at 0 and $p at 0x36
}

rule HUNT_Virus_M0yv_Office_Layout
{
    meta:
        description = "Hunting: OOXML document with customXml/customXml1.xml and customUI/customUI.xml parts (M0yv layout). Legitimate add-ins use this layout too - review hits manually."
        author = "@thanhnd993"
        date = "2026-12-13"
        family = "Virus.M0yv"
        score = 50
        license = "DRL 1.1"
    strings:
        $f1 = "customXml/customXml1.xml"
        $f2 = "customUI/customUI.xml"
    condition:
        uint32(0) == 0x04034B50 and $f1 and $f2
}
