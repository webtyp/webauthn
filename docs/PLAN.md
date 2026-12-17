---
PLAN: "feat(webauthn): Ceremonies — la capacidad de passkey que el main del navegador entrega como valor"
EXECUTOR: local
REVIEWER: none
---

> Lee `AGENTS.md` en la raíz del repo antes de cualquier cambio.
> Termina por tu cuenta: cuando la verificación de entrega pase, marca la fase en el master y sigue con la siguiente.

# Plan: `webauthn.Ceremonies` (ACCESS_STEP_UP D11 = P9 A)

## Por qué
`v0.1.34` movió las ceremonias del navegador a `webauthn/frontend/` (`syscall/js`) como funciones sueltas
`frontend.Create`/`frontend.Get`. Quien las llama (`auth/passkey/entry`) también lo compila el servidor (lo nombra
`config/browser.go` de cada app), y deja de compilar. Regla (**project-layout** «Sides»): lo que cambia por plataforma
lo elige el `main` y entra como valor. Este repo declara el contrato en la raíz y `frontend/` lo cumple.

## Herramientas
```bash
go install webtyp.com/devflow/cmd/gotest@latest
go install webtyp.com/lang/cmd/langc@latest
```

## Búsqueda en el ecosistema
- `grep -rn "Ceremonies\|PasskeyDevice" ~/Dev/Project/webtyp ~/Dev/Project/veltylabs --include=*.go` → nada: concepto **nuevo**.
- Lo más cercano: `appkit/browser.Device` (`appkit/browser/offline.go:41`), la bolsa de «lo que solo tiene un navegador»; la reusa `appkit` en su plan (`appkit/docs/PLAN_PASSKEY_DEVICE.md`), no este repo.
- Consumidores: `auth/passkey/entry/entry.go` (plan de `auth`); `keyring/browser/passkey.go` (API vieja `webauthn.Create/Get/Available` de v0.1.16; fila F4b-keyring del master); `veltylabs/iam/modules/panel/passkey.go` (API vieja; lo borra D92).

## Diseño (gate de api-design)
1. **Prior art (sin verificar en esta sesión):** Kotlin Multiplatform `expect/actual` (la plataforma da la implementación); Flutter plugins (interfaz en Dart, implementación por plataforma registrada por la app); `io.Reader` en Go (la función recibe la capacidad como valor). Aquí: interfaz en la raíz + valor que entrega el `main`, sin estado global.
2. **Nombres:** `Ceremonies` (las ceremonias de WebAuthn: crear y obtener, palabra del estándar W3C); métodos `Create`/`Get` (los de `navigator.credentials`); `PasskeyDevice` («un equipo que sabe de passkeys») con `Passkeys()`.
3. **Ledger:** conceptos +2 (`Ceremonies`, `PasskeyDevice`) · archivos que toca una app 0 · formas de hacer lo mismo 0 (las funciones sueltas pasan a ser métodos; no quedan dos).
4. **Dónde:** la raíz de `webauthn` (tipos puros, ya tiene `CreateOptions`/`Credential`); `frontend/` la implementación.
5. **Borra:** las funciones exportadas `frontend.Create` y `frontend.Get` (quedan como métodos).

## Etapa 1 — contrato en la raíz
`types.go`, al final:
```go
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
```

## Etapa 2 — `frontend.Ceremonies`
- `frontend/create.go`: `func Create(` → `func create(`. `frontend/get.go`: `func Get(` → `func get(`.
- `frontend/webauthn.go`, después de `PlatformAuthenticatorAvailable`:
```go
// Ceremonies is the browser's webauthn.Ceremonies; the browser main gives it (appkit/frontend.Device.Passkeys).
type Ceremonies struct{}

var _ webauthn.Ceremonies = Ceremonies{}

// Create runs navigator.credentials.create (see webauthn.Ceremonies).
func (Ceremonies) Create(opts webauthn.CreateOptions) (*webauthn.Credential, error) { return create(opts) }

// Get runs navigator.credentials.get (see webauthn.Ceremonies).
func (Ceremonies) Get(opts webauthn.GetOptions) (*webauthn.Assertion, error) { return get(opts) }
```
  (añade `"webtyp.com/webauthn"` a los imports de `webauthn.go`).
- Tests de `frontend/` (son `package frontend_test`): cada `frontend.Create(` → `frontend.Ceremonies{}.Create(` (10)
  y cada `frontend.Get(` → `frontend.Ceremonies{}.Get(` (14), en `create_test.go`, `get_test.go`, `prf_test.go`.
  `frontend.Available` y `frontend.PlatformAuthenticatorAvailable` no cambian.

## Etapa 3 — documentación
- `README.md`: la primera línea deja de decir `//go:build wasm`: «las ceremonias del navegador están en
  `webauthn/frontend` (`Ceremonies{}`), que el `main` del navegador entrega como `webauthn.Ceremonies`; la raíz y
  `server/` compilan en todas partes». Agrega el ejemplo de uso con `passkeys.Create(...)`.
- `docs/ARCHITECTURE.md`: tabla de paquetes con raíz (contrato + tipos), `frontend/` (implementación, `syscall/js`), `server/`.

## Verificación de entrega
```bash
cd ~/Dev/Project/webtyp/webauthn
go build ./... && go vet ./...                 # raíz y server compilan en el servidor
GOOS=js GOARCH=wasm go vet ./frontend/          # frontend compila en el navegador
grep -rn "^func Create\|^func Get" frontend/    # sin salida
grep -rn "go:build" --include=*.go .            # sin salida
gotest                                          # verde (incluye el pase en Chrome de frontend/)
langc sync .                                    # sin pendientes
```
Luego marca F4b-webauthn 🟢 local en `webtyp/docs/ACCESS_STEP_UP_MASTER_PLAN.md`. No publiques: `gopush` es F6.
