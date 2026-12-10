// Package keys holds the project's signed key list, the one node images are
// built with, and the fingerprint of the root that must have signed it.
// Both are public: the list holds only public keys and a signature.
package keys

import _ "embed"

// Operator is the signed key list in operator.json, a copy of the one
// ghost root new writes to ~/.config/ghost/keys/operator.json.
//
//go:embed operator.json
var Operator []byte

// OperatorRoot is the fingerprint of the root that signs Operator, as ghost
// keys prints it. A list signed by any other key is refused.
const OperatorRoot = "sha256:ebbc8bc8c6f2253a614125e2d42264c748e4d3430b4de288e9eda439f4e3f2e0"
