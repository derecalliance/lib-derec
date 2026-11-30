// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

package native

import (
	"sync"

	"github.com/ebitengine/purego"
)

var (
	reservedKeysOnce sync.Once
	reservedKeysFn   func() *byte
)

// ReservedKeys wraps derec_reserved_keys: the JSON object naming the
// communication-info keys the library reserves, released after copying.
func ReservedKeys() string {
	reservedKeysOnce.Do(func() {
		purego.RegisterFunc(&reservedKeysFn, symbol("derec_reserved_keys"))
	})
	return stringFromCString(reservedKeysFn())
}
