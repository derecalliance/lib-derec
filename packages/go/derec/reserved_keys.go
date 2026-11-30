// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

package derec

import (
	"encoding/json"
	"fmt"
	"sync"

	"github.com/derecalliance/lib-derec/packages/go/internal/native"
)

// ReservedKeyNames are the communication-info keys the library reserves for
// itself. An application's own entries must not use them: the library writes
// them into the stored channel info of every peer, and drops any an
// application tries to set. The names come from the library.
type ReservedKeyNames struct {
	// MinProtocolVersion is the lowest protocol version a peer accepts.
	MinProtocolVersion string `json:"min_protocol_version"`
	// ProtocolVersion is the protocol version a peer speaks.
	ProtocolVersion string `json:"protocol_version"`
	// DeprecatedBelow is the version below which a peer deprecates its
	// counterparts.
	DeprecatedBelow string `json:"deprecated_below"`
	// KeyRotation is a peer's key-rotation stance: "unsupported", "disabled"
	// or "enabled".
	KeyRotation string `json:"key_rotation"`
	// ReplicaID is the replica id a peer carries.
	ReplicaID string `json:"replica_id"`
}

// ReservedKeys returns the reserved communication-info key names, read from
// the library. It panics if the library returns text that is not the key
// object, a packaging fault like a missing native symbol.
func ReservedKeys() ReservedKeyNames {
	return reservedKeys()
}

var reservedKeys = sync.OnceValue(func() ReservedKeyNames {
	var names ReservedKeyNames
	if err := json.Unmarshal([]byte(native.ReservedKeys()), &names); err != nil {
		panic(fmt.Errorf("derec: reserved keys: %w", err))
	}
	return names
})
