package frontend

import (
	"webtyp.com/js"

	"webtyp.com/await"
	"webtyp.com/webauthn"
)

// Available reports whether the browser exposes the WebAuthn API at all.
func Available() bool {
	nav := js.Global().Get("navigator")
	if nav.IsUndefined() || nav.IsNull() {
		return false
	}
	creds := nav.Get("credentials")
	if creds.IsUndefined() || creds.IsNull() {
		return false
	}
	pkc := js.Global().Get("PublicKeyCredential")
	return !pkc.IsUndefined() && !pkc.IsNull()
}

// PlatformAuthenticatorAvailable blocks until the browser answers whether a
// built-in authenticator (Touch ID, Windows Hello, Android biometrics) exists.
func PlatformAuthenticatorAvailable() bool {
	if !Available() {
		return false
	}
	pkc := js.Global().Get("PublicKeyCredential")
	fn := pkc.Get("isUserVerifyingPlatformAuthenticatorAvailable")
	if fn.IsUndefined() || fn.IsNull() {
		return false
	}
	promise := pkc.Call("isUserVerifyingPlatformAuthenticatorAvailable")
	res, err := await.Promise(promise)
	if err != nil {
		return false
	}
	if res.Type() == js.TypeBoolean {
		return res.Bool()
	}
	return false
}

// Ceremonies is the browser's webauthn.Ceremonies; the browser main gives it (appkit/frontend.Device.Passkeys).
type Ceremonies struct{}

var _ webauthn.Ceremonies = Ceremonies{}

// Create runs navigator.credentials.create (see webauthn.Ceremonies).
func (Ceremonies) Create(opts webauthn.CreateOptions) (*webauthn.Credential, error) {
	return create(opts)
}

// Get runs navigator.credentials.get (see webauthn.Ceremonies).
func (Ceremonies) Get(opts webauthn.GetOptions) (*webauthn.Assertion, error) {
	return get(opts)
}

// JS conversion helpers

func bytesToArrayBuffer(b []byte) js.Value {
	if len(b) == 0 {
		return js.Global().Get("ArrayBuffer").New(0)
	}
	ua := js.Global().Get("Uint8Array").New(len(b))
	for i, v := range b {
		ua.SetIndex(i, int(v))
	}
	return ua.Get("buffer")
}

func arrayBufferToBytes(v js.Value) []byte {
	if v.IsUndefined() || v.IsNull() {
		return nil
	}
	ua := js.Global().Get("Uint8Array").New(v)
	length := ua.Get("length").Int()
	if length == 0 {
		return nil
	}
	b := make([]byte, length)
	for i := range b {
		b[i] = byte(ua.Index(i).Int())
	}
	return b
}
