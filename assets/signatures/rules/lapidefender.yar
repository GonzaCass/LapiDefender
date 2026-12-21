// LapiDefender, MIT. Diagnostic patterns only.
rule ClickFix_Clipboard_Lure
{
    meta:
        description = "Página con indicadores de un señuelo ClickFix para Windows"
    strings:
        $page = "<html" ascii nocase
        $clipboard = "navigator.clipboard.writeText" ascii
        $fallback = "execCommand('copy')" ascii
        $win = "Win + R" ascii nocase
        $windows = "Windows + R" ascii nocase
        $paste = "Ctrl + V" ascii nocase
        $control = "Ctrl+V" ascii nocase
    condition:
        filesize < 2MB and $page and
        ($clipboard or $fallback) and ($win or $windows) and ($paste or $control)
}

rule ClickFix_PdfViewer_Artifacts
{
    meta:
        description = "Indicadores de la campaña de la extensión falsa PDF Viewer"
        reference = "https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/"
    strings:
        $task = "PDFViewerMaintenance" ascii wide nocase fullword
        $extension = "PDFViewerExt" ascii wide nocase fullword
        $runner = "inject-runner.js" ascii wide nocase fullword
        $stage = "rescue_stage1" ascii wide nocase fullword
    condition:
        filesize < 2MB and 3 of them
}
