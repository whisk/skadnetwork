//go:build js && wasm

package main

import (
	"syscall/js"

	"github.com/whisk/skadnetwork/internal/wasm"
)

func main() {
	js.Global().Set("skadnetworkValidate", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 1 {
			return `{"valid":false,"errorKind":"invalid_request","errorMessage":"missing request argument"}`
		}
		return wasm.ValidateJSON(args[0].String())
	}))

	js.Global().Set("skadnetworkSignTest", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 1 {
			return `{"ok":false,"errorMessage":"missing payload argument"}`
		}
		permissive := len(args) > 1 && args[1].Truthy()
		return wasm.SignTestPostbackJSON(args[0].String(), permissive)
	}))

	js.Global().Set("skadnetworkSignImpression", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 1 {
			return `{"valid":false,"errorKind":"invalid_request","errorMessage":"missing request argument"}`
		}
		return wasm.SignImpressionJSON(args[0].String())
	}))

	js.Global().Set("skadnetworkVerifyImpression", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 1 {
			return `{"valid":false,"errorKind":"invalid_request","errorMessage":"missing request argument"}`
		}
		return wasm.VerifyImpressionJSON(args[0].String())
	}))

	js.Global().Set("skadnetworkSignWebAd", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 1 {
			return `{"valid":false,"errorKind":"invalid_request","errorMessage":"missing request argument"}`
		}
		return wasm.SignWebAdJSON(args[0].String())
	}))

	js.Global().Set("skadnetworkVerifyWebAd", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 1 {
			return `{"valid":false,"errorKind":"invalid_request","errorMessage":"missing request argument"}`
		}
		return wasm.VerifyWebAdJSON(args[0].String())
	}))

	js.Global().Set("skadnetworkEncodeWebAdNonce", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 1 {
			return `{"ok":false,"errorMessage":"missing uuid argument"}`
		}
		return wasm.EncodeWebAdNonceJSON(args[0].String())
	}))

	js.Global().Set("skadnetworkGenerateKeypair", js.FuncOf(func(_ js.Value, _ []js.Value) any {
		return wasm.GenerateKeypairJSON()
	}))

	// Block forever so exported JS callbacks remain live for the page session.
	select {}
}
