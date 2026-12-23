$word = New-Object -ComObject Word.Application
$word.Visible = $false
$filePath = "c:\Users\athar\OneDrive\Desktop\Freelancing\threat-lens\PROJECT_STAGE_I_SYNOPSIS_GUIDE vvt final.doc"
$outPath = "c:\Users\athar\OneDrive\Desktop\Freelancing\threat-lens\doc_content.txt"
$doc = $word.Documents.Open($filePath)
$doc.Content.Text | Out-File -Encoding utf8 $outPath
$doc.Close()
$word.Quit()
