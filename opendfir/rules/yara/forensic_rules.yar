rule Nightfall_Ransomware_Encryptor {
    meta:
        author = "Mohamed Lefi - OpenDFIR Threat Intel"
        severity = "CRITICAL"
        mitre_technique = "T1486"
        description = "Detects Nightfall Ransomware payload, shadow copy deletion, and ransom note markers"
    strings:
        $vss = "vssadmin.exe delete shadows /all /quiet" ascii wide nocase
        $wba = "wbadmin DELETE SYSTEMSTATEBACKUP" ascii wide nocase
        $ext = ".nightfall_locked" ascii wide nocase
        $note = "YOUR NETWORK HAS BEEN ENCRYPTED BY NIGHTFALL" ascii wide nocase
        $api1 = "CryptEncrypt" ascii
        $api2 = "VirtualAllocEx" ascii
    condition:
        any of ($vss, $wba, $ext, $note) or ($api1 and $api2)
}

rule CobaltStrike_or_Reflective_Beacon_Memory {
    meta:
        author = "Mohamed Lefi - OpenDFIR Threat Intel"
        severity = "CRITICAL"
        mitre_technique = "T1055.012"
        description = "Detects reflective DLL injection, RWX memory caves, and C2 beacon configurations"
    strings:
        $c2_ip1 = "185.220.101.44" ascii wide
        $c2_ip2 = "45.133.1.88" ascii wide
        $c2_dom = "cdn-update-telemetry.com" ascii wide nocase
        $pipe = "\\\\.\\pipe\\msagent_" ascii wide
        $rwx = "PAGE_EXECUTE_READWRITE" ascii
        $refl = "ReflectiveLoader" ascii
    condition:
        any of ($c2_ip1, $c2_ip2, $c2_dom, $pipe, $refl) or $rwx
}

rule Suspicious_Macro_Phishing_Document {
    meta:
        author = "Mohamed Lefi - OpenDFIR Threat Intel"
        severity = "HIGH"
        mitre_technique = "T1566.001"
        description = "Detects malicious Office macro auto-execution and PowerShell stager cradle"
    strings:
        $m1 = "AutoOpen" ascii wide nocase
        $m2 = "Document_Open" ascii wide nocase
        $ps1 = "powershell.exe -NoP -NonI -W Hidden -Enc" ascii wide nocase
        $ps2 = "FromBase64String" ascii wide nocase
        $url = "invoice_urgent_Q3.docm" ascii wide nocase
    condition:
        any of ($m1, $m2, $ps1, $ps2, $url)
}
