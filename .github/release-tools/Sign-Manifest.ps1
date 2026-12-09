# Sign-Manifest.ps1 - RS256 υπογραφή του manifest.json (γράφει manifest.json.sig). Κλειδί από μεταβλητή περιβάλλοντος ή αρχείο (-KeyFile).
param([Parameter(Mandatory)][string]$ManifestPath, [string]$KeyEnvVar = 'APP_SIGNING_KEY', [string]$KeyFile, [string]$SigPath)
$ErrorActionPreference = 'Stop'
function From-B64Url([string]$s) { $s = $s.Replace('-', '+').Replace('_', '/'); switch ($s.Length % 4) { 2 { $s += '==' } 3 { $s += '=' } }; [Convert]::FromBase64String($s) }
function To-B64Url([byte[]]$b) { [Convert]::ToBase64String($b).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
$json = if ($KeyFile) { [System.IO.File]::ReadAllText($KeyFile).TrimStart([char]0xFEFF) } else { [Environment]::GetEnvironmentVariable($KeyEnvVar) }
if ([string]::IsNullOrWhiteSpace($json)) { throw "Λείπει το ιδιωτικό κλειδί ($(if ($KeyFile) { $KeyFile } else { $KeyEnvVar }))" }
$k = $json | ConvertFrom-Json
$p = New-Object System.Security.Cryptography.RSAParameters
$p.Modulus = From-B64Url $k.n; $p.Exponent = From-B64Url $k.e; $p.D = From-B64Url $k.d; $p.P = From-B64Url $k.p; $p.Q = From-B64Url $k.q; $p.DP = From-B64Url $k.dp; $p.DQ = From-B64Url $k.dq; $p.InverseQ = From-B64Url $k.inverseq
$rsa = [System.Security.Cryptography.RSA]::Create(); $rsa.ImportParameters($p)
$bytes = [System.IO.File]::ReadAllBytes($ManifestPath)
$sig = $rsa.SignData($bytes, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
if (-not $SigPath) { $SigPath = $ManifestPath + '.sig' }
$sigJson = ([ordered]@{ kid = [string]$k.kid; alg = 'RS256'; sig = (To-B64Url $sig) } | ConvertTo-Json -Compress)
[System.IO.File]::WriteAllText($SigPath, $sigJson, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Υπογράφηκε: $SigPath"
