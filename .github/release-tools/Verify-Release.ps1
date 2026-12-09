# Verify-Release.ps1 - Έλεγχος πακέτου: έκδοση, zip, υπογραφή με δημόσιο κλειδί ρόλου app.
param([Parameter(Mandatory)][string]$Dir, [Parameter(Mandatory)][string]$KeysPath, [string]$Version, [switch]$AllowRecovery, [switch]$SkipSignature, [switch]$Install, [string[]]$AllowedKids)
$ErrorActionPreference = 'Stop'
function From-B64Url([string]$s) { $s = $s.Replace('-', '+').Replace('_', '/'); switch ($s.Length % 4) { 2 { $s += '==' } 3 { $s += '=' } }; [Convert]::FromBase64String($s) }
function Sha256([byte[]]$b) { $h = [System.Security.Cryptography.SHA256]::Create(); try { (($h.ComputeHash($b) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $h.Dispose() } }
$mp = Join-Path $Dir $(if ($Install) { 'install-manifest.json' } else { 'manifest.json' })
$mb = [IO.File]::ReadAllBytes($mp)
$man = [Text.Encoding]::UTF8.GetString($mb).TrimStart([char]0xFEFF) | ConvertFrom-Json
if ($Install) { if ([string]$man.kind -ne 'install' -or [int]$man.schema -ne 1) { throw 'Δεν είναι πακέτο αρχείων εγκατάστασης' } }
else {
    if ([string]$man.version -ne $Version) { throw "Το manifest λέει έκδοση $($man.version), ζητήθηκε $Version" }
    if ([string]$man.kind -ne 'payload' -or [int]$man.schema -ne 1) { throw 'Το manifest δεν είναι payload schema 1' }
}
if (-not $AllowRecovery -and $man.PSObject.Properties['recovery']) { throw 'Κανονική έκδοση με «μήνυμα ανάκτησης» μέσα: απορρίπτεται (μόνο η έκδοση ανάκτησης με το a2 το έχει)' }
$zp = Join-Path $Dir ([string]$man.archive.name)
if (-not (Test-Path -LiteralPath $zp)) { throw "Λείπει το $($man.archive.name)" }
$zb = [IO.File]::ReadAllBytes($zp)
if ((Sha256 $zb) -ne [string]$man.archive.sha256 -or $zb.Length -ne [int64]$man.archive.size) { throw 'Το zip δεν ταιριάζει με το manifest (hash/μέγεθος)' }
if ($SkipSignature) { Write-Host "Έλεγχος πακέτου ΟΚ $(if ($Install) { "(αρχεία εγκατάστασης $($man.sequence))" } else { "($Version)" })"; return }
$so = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($mp + '.sig')).TrimStart([char]0xFEFF) | ConvertFrom-Json
$keys = @((Get-Content -LiteralPath $KeysPath -Raw -Encoding UTF8 | ConvertFrom-Json).keys | Where-Object { [string]$_.role -eq 'app' -and [string]$_.kid -eq [string]$so.kid })
if ($keys.Count -eq 0 -or [string]$so.alg -ne 'RS256') { throw "Άγνωστο κλειδί υπογραφής ($($so.kid))" }
if ($AllowedKids -and $AllowedKids -notcontains [string]$so.kid) { throw "Το κλειδί $($so.kid) δεν επιτρέπεται για αυτό το πακέτο" }
$p = New-Object System.Security.Cryptography.RSAParameters
$p.Modulus = From-B64Url ([string]$keys[0].n); $p.Exponent = From-B64Url ([string]$keys[0].e)
$rsa = [System.Security.Cryptography.RSA]::Create(); $rsa.ImportParameters($p)
if (-not $rsa.VerifyData($mb, (From-B64Url ([string]$so.sig)), [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)) { throw 'Η υπογραφή ΔΕΝ επαληθεύεται με το δημόσιο κλειδί' }
Write-Host "Επαληθεύτηκε: $(if ($Install) { "αρχεία εγκατάστασης $($man.sequence)" } else { "έκδοση $Version" }), κλειδί $($so.kid), zip $($man.archive.name)"
