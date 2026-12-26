package keys

// Grant is the complete list and scope assignment the operator authorizes.
type Grant struct {
	List   Envelope    `json:"list"`
	Roots  []PublicKey `json:"roots"`
	Scopes []string    `json:"scopes"`
}

func RootsMessage(nonce string, data []byte) []byte {
	return append([]byte("gohost enrol roots v1\n"+nonce+"\n"), data...)
}
