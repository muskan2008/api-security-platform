# Updates the table of contents and the lists of figures/tables with Microsoft Word, saves the .docx and
# exports a PDF. Works on a uniquely named temporary copy so that Word's per-file recovery prompts can
# never block the automation. Usage:  powershell -File finalize_report.ps1
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$docx = Join-Path $here "API_Security_Platform_Final_Report.docx"
$pdf = Join-Path $here "API_Security_Platform_Final_Report.pdf"
$work = Join-Path $env:TEMP ("asp-report-" + [guid]::NewGuid().ToString("N") + ".docx")
$workPdf = [IO.Path]::ChangeExtension($work, ".pdf")
Copy-Item -LiteralPath $docx -Destination $work
function Log($m) { Write-Output "$(Get-Date -Format T) $m" }
$word = New-Object -ComObject Word.Application
$word.Visible = $false
$word.DisplayAlerts = 0
try {
    $doc = $word.Documents.Open($work, $false, $false, $false)
    Log "opened"
    # Compact built-in list styles: toc 1, toc 2, table of figures (wdStyle constants).
    foreach ($id in -20, -21, -36) {
        $st = $doc.Styles.Item($id)
        $st.ParagraphFormat.LineSpacingRule = 5
        $st.ParagraphFormat.LineSpacing = 13.8
        $st.ParagraphFormat.SpaceAfter = 2
        $st.Font.Size = 11
    }
    foreach ($toc in $doc.TablesOfContents) { $toc.Update() }
    foreach ($tof in $doc.TablesOfFigures) { $tof.Update() }
    Log "contents and lists updated"
    Log "pages=$($doc.ComputeStatistics(2))"
    $doc.Save()
    $doc.ExportAsFixedFormat([string]$workPdf, 17)
    $doc.Close()
    Log "saved and exported"
} finally {
    $word.Quit()
}
Copy-Item -LiteralPath $work -Destination $docx -Force
Copy-Item -LiteralPath $workPdf -Destination $pdf -Force
Remove-Item -LiteralPath $work, $workPdf -Force
Log "written $docx and $pdf"
