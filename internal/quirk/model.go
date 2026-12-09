package quirk

// AuthQuirks captures server-specific SSH / authentication oddities.
type AuthQuirks struct {
	PreferKeyboardInteractive bool   `yaml:"prefer_keyboard_interactive,omitempty"`
	LegacyKexAlgorithms       bool   `yaml:"legacy_kex_algorithms,omitempty"`
	InsecureIgnoreHostKey     bool   `yaml:"insecure_ignore_host_key,omitempty"`
	Term                      string `yaml:"term,omitempty"`
	ConnectTimeoutSec         int    `yaml:"connect_timeout_sec,omitempty"`
}

// LoginStep defines one expect/send interaction during bastion or post-connect login.
type LoginStep struct {
	Expect     string `yaml:"expect"`                 // Regex pattern to wait for in remote output
	Send       string `yaml:"send"`                   // Payload to send; supports {{secret}} and {{secret:slot}}
	TimeoutSec int    `yaml:"timeout_sec,omitempty"`  // Defaults to 15s
}

// Recipe is the machine-executable login playbook stored at ~/.kpt/quirks/<id>.yaml.
type Recipe struct {
	ID            string      `yaml:"id"`
	Transport     string      `yaml:"transport"` // "ssh" (default)
	Host          string      `yaml:"host"`      // host:port (defaults to :22 if port omitted)
	User          string      `yaml:"user"`
	AuthMethod    string      `yaml:"auth_method,omitempty"` // "auto" | "password" | "key" | "keyboard-interactive"
	AuthQuirks    AuthQuirks  `yaml:"auth_quirks,omitempty"`
	LoginSteps    []LoginStep `yaml:"login_steps,omitempty"`
	PostLoginInit []string    `yaml:"post_login_init,omitempty"`
	ReadyPrompt   string      `yaml:"ready_prompt,omitempty"`
}
