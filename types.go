package webauthn

// CreateOptions describes a registration ceremony.
type CreateOptions struct {
	RPID             string // relying party id — the origin's domain, e.g. "app.example.com"
	RPName           string
	UserID           []byte // opaque, stable, never the email
	UserName         string // shown in the account picker
	UserDisplayName  string
	Challenge        []byte // 32 random bytes; server-issued for auth, local for encryption
	ResidentKey      bool   // true for a discoverable passkey
	UserVerification string // "required" | "preferred" | "discouraged"
	EnablePRF        bool   // request the prf extension
}

// Credential is the result of a registration ceremony.
type Credential struct {
	ID          []byte
	RawResponse string // base64url JSON, ready to POST to a verifier
	PRFEnabled  bool   // the authenticator will honour prf on later assertions
}

// GetOptions describes an assertion ceremony.
type GetOptions struct {
	RPID             string
	Challenge        []byte
	AllowCredentials [][]byte // empty means "any discoverable credential"
	UserVerification string
	PRFSalt          []byte // non-nil requests prf evaluation with this salt
}

// Assertion is the result of an assertion ceremony.
type Assertion struct {
	CredentialID []byte
	RawResponse  string // base64url JSON, ready to POST to a verifier
	PRFOutput    []byte // 32 bytes, or nil when prf was not requested or not supported
}
