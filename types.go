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

// Ceremonies runs the passkey ceremonies of a browser. The browser main gives it as a value
// (webauthn/frontend.Ceremonies{}); code the server also compiles receives it and never imports frontend/.
//
//	cred, err := passkeys.Create(webauthn.CreateOptions{RPID: rpID, UserID: userID, Challenge: challenge})
type Ceremonies interface {
	Create(opts CreateOptions) (*Credential, error) // navigator.credentials.create; blocks: call it from a goroutine started by a click
	Get(opts GetOptions) (*Assertion, error)        // navigator.credentials.get; same rule
}

// PasskeyDevice is a browser device that runs passkey ceremonies. A screen asks the device it received for it:
//
//	if p, ok := d.Device.(webauthn.PasskeyDevice); ok { passkeys = p.Passkeys() }
type PasskeyDevice interface {
	Passkeys() Ceremonies
}
