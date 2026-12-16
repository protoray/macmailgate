/*
 * macmailgate Starter YARA Rules
 * License: MIT (Copyright (c) 2026 Ray and macmailgate contributors)
 * Compatible with yara-x (VirusTotal pure-Rust YARA engine).
 */

rule EICAR_Test_File
{
    meta:
        description = "Detects the standard EICAR antivirus test signature"
        author = "macmailgate contributors"
        license = "MIT"
        severity = "high"

    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii

    condition:
        $eicar
}

rule Suspicious_Office_VBA_Macro
{
    meta:
        description = "Detects suspicious Office VBA auto-execution and shell launch indicators"
        author = "macmailgate contributors"
        license = "MIT"
        severity = "high"

    strings:
        $vba_attr = "Attribute VB_Name" nocase ascii wide
        $auto_open1 = "AutoOpen" nocase ascii wide
        $auto_open2 = "Auto_Open" nocase ascii wide
        $auto_doc = "Document_Open" nocase ascii wide
        $auto_wb = "Workbook_Open" nocase ascii wide
        $exec_wscript = "WScript.Shell" nocase ascii wide
        $exec_create = "CreateObject" nocase ascii wide
        $exec_shell = "Shell(" nocase ascii wide
        $exec_ps = "powershell" nocase ascii wide

    condition:
        ($vba_attr or any of ($auto_*)) and any of ($exec_*)
}

rule Suspicious_Encoded_PowerShell
{
    meta:
        description = "Detects encoded or obfuscated PowerShell execution patterns"
        author = "macmailgate contributors"
        license = "MIT"
        severity = "high"

    strings:
        $ps = "powershell" nocase ascii wide
        $enc_cmd = "-EncodedCommand" nocase ascii wide
        $enc_short = "-enc " nocase ascii wide
        $enc_b64 = "FromBase64String" nocase ascii wide
        $exec_iex = "IEX" nocase ascii wide fullword
        $exec_invoke = "Invoke-Expression" nocase ascii wide
        $exec_webclient = "Net.WebClient" nocase ascii wide
        $exec_dl = "DownloadString" nocase ascii wide

    condition:
        ($ps and (any of ($enc_*) or any of ($exec_*))) or
        (any of ($enc_*) and any of ($exec_*))
}

rule Suspicious_HTML_Smuggling
{
    meta:
        description = "Detects HTML smuggling using Blob, Base64 decoding, and client-side object URLs"
        author = "macmailgate contributors"
        license = "MIT"
        severity = "high"

    strings:
        $blob = "Blob(" nocase ascii
        $uint8 = "Uint8Array" nocase ascii
        $atob = "atob(" nocase ascii
        $obj_url = "createObjectURL" nocase ascii
        $ms_save = "msSaveOrOpenBlob" nocase ascii
        $download = "download" nocase ascii

    condition:
        ($atob and ($blob or $uint8) and ($obj_url or $ms_save)) or
        ($atob and $obj_url and $download)
}

rule Embedded_Executable_Magic
{
    meta:
        description = "Detects PE (MZ + DOS stub) or Mach-O executable headers inside payloads or attachments"
        author = "macmailgate contributors"
        license = "MIT"
        severity = "high"

    strings:
        $pe_mz = "MZ" ascii
        $pe_dos = "This program cannot be run in DOS mode" ascii
        $macho_64_le = { CF FA ED FE }
        $macho_32_le = { CE FA ED FE }
        $macho_64_be = { FE ED FA CF }
        $macho_32_be = { FE ED FA CE }
        $macho_text = "__TEXT" ascii

    condition:
        ($pe_mz and $pe_dos) or
        ($macho_64_le at 0 or $macho_32_le at 0 or $macho_64_be at 0 or $macho_32_be at 0) or
        (($macho_64_le or $macho_32_le or $macho_64_be or $macho_32_be) and $macho_text)
}
