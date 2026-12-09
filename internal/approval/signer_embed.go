package approval

import _ "embed"

// SignerHTML is the self-contained offline iPhone PWA approval signer.
//
//go:embed web/signer.html
var SignerHTML []byte
