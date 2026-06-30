/*
    PhishGuard — Built-in YARA rules for email attachment scanning.

    These rules detect common phishing attachment patterns:
    - Office macros (VBA)
    - Executable disguised as documents
    - HTML credential harvesting forms
    - Suspicious JavaScript
    - PDF with embedded actions
*/

rule Phish_Office_Macro_VBA
{
    meta:
        description = "Detects VBA macro indicators in Office documents"
        author = "PhishGuard"
        severity = "high"
        category = "macro"

    strings:
        $vba1 = "VBA" ascii wide
        $vba2 = "Attribute VB_" ascii
        $vba3 = "Sub AutoOpen" ascii nocase
        $vba4 = "Sub Document_Open" ascii nocase
        $vba5 = "Sub Workbook_Open" ascii nocase
        $vba6 = "Shell" ascii
        $vba7 = "WScript.Shell" ascii nocase
        $vba8 = "PowerShell" ascii nocase
        $vba9 = "CreateObject" ascii nocase
        $vba10 = "cmd.exe" ascii nocase

    condition:
        any of ($vba1, $vba2) and any of ($vba3, $vba4, $vba5) and any of ($vba6, $vba7, $vba8, $vba9, $vba10)
}

rule Phish_Office_Macro_Obfuscated
{
    meta:
        description = "Detects obfuscated VBA macros (common in phishing)"
        author = "PhishGuard"
        severity = "critical"
        category = "macro"

    strings:
        $chr_call = /Chr\(\d{2,3}\)/ ascii nocase
        $chrw_call = /ChrW\(\d{2,5}\)/ ascii nocase
        $concat = /&\s*Chr/ ascii nocase
        $base64 = "FromBase64String" ascii nocase
        $env_var = "Environ(" ascii nocase

    condition:
        (3 of ($chr_call, $chrw_call, $concat)) or
        ($base64 and any of ($chr_call, $chrw_call)) or
        ($env_var and any of ($chr_call, $chrw_call, $concat))
}

rule Phish_HTML_Credential_Form
{
    meta:
        description = "HTML file with credential harvesting form"
        author = "PhishGuard"
        severity = "high"
        category = "credential_harvesting"

    strings:
        $form = "<form" ascii nocase
        $input_pass = "type=\"password\"" ascii nocase
        $input_pass2 = "type='password'" ascii nocase
        $action = "action=" ascii nocase
        $login = "login" ascii nocase
        $signin = "sign in" ascii nocase
        $submit = "submit" ascii nocase
        $phish_word1 = "verify" ascii nocase
        $phish_word2 = "confirm" ascii nocase
        $phish_word3 = "update your" ascii nocase

    condition:
        $form and
        ($input_pass or $input_pass2) and
        $action and
        2 of ($login, $signin, $submit, $phish_word1, $phish_word2, $phish_word3)
}

rule Phish_Executable_Disguised
{
    meta:
        description = "Executable file with document-like extension or icon"
        author = "PhishGuard"
        severity = "critical"
        category = "malware"

    strings:
        $mz = { 4D 5A }  // MZ header
        $pe = "PE\x00\x00" // PE signature

    condition:
        $mz at 0 and $pe
}

rule Phish_JavaScript_Dropper
{
    meta:
        description = "JavaScript with download/execute patterns"
        author = "PhishGuard"
        severity = "high"
        category = "dropper"

    strings:
        $wscript = "WScript" ascii nocase
        $activex = "ActiveXObject" ascii nocase
        $xmlhttp = "XMLHTTP" ascii nocase
        $shell = "Shell" ascii nocase
        $run = ".Run" ascii nocase
        $exec = ".Exec" ascii nocase
        $save = "SaveToFile" ascii nocase
        $eval = "eval(" ascii nocase
        $fromcharcode = "fromCharCode" ascii nocase

    condition:
        ($wscript or $activex) and
        ($xmlhttp or $shell) and
        any of ($run, $exec, $save) or
        ($eval and $fromcharcode)
}

rule Phish_PDF_Suspicious_Action
{
    meta:
        description = "PDF with suspicious embedded actions"
        author = "PhishGuard"
        severity = "medium"
        category = "pdf"

    strings:
        $pdf = "%PDF" ascii
        $js = "/JavaScript" ascii nocase
        $launch = "/Launch" ascii nocase
        $openaction = "/OpenAction" ascii nocase
        $uri = "/URI" ascii nocase
        $submitform = "/SubmitForm" ascii nocase
        $embedded = "/EmbeddedFile" ascii nocase

    condition:
        $pdf at 0 and
        ($js or $launch) and
        ($openaction or $uri or $submitform or $embedded)
}

rule Phish_RTF_Exploit
{
    meta:
        description = "RTF with potential exploit objects (e.g., CVE-2017-11882)"
        author = "PhishGuard"
        severity = "critical"
        category = "exploit"

    strings:
        $rtf = "{\\rtf" ascii
        $objdata = "\\objdata" ascii nocase
        $equation = "Equation.3" ascii nocase  // CVE-2017-11882
        $package = "Package" ascii nocase
        $oleobj = "\\objocx" ascii nocase

    condition:
        $rtf at 0 and
        $objdata and
        any of ($equation, $package, $oleobj)
}
