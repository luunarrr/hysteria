package cmd

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	camo "github.com/apernet/hysteria/extras/v2/camouflage"
)

func TestDerivePSKFromReader(t *testing.T) {
	want := base64.StdEncoding.EncodeToString(camo.DerivePSK("alice:hunter2"))

	got, err := derivePSKFromReader(strings.NewReader("alice:hunter2"))
	require.NoError(t, err)
	assert.Equal(t, want, got)

	gotNewline, err := derivePSKFromReader(strings.NewReader("Alice:hunter2\r\n"))
	require.NoError(t, err)
	assert.Equal(t, want, gotNewline)

	gotSpace, err := derivePSKFromReader(strings.NewReader("alice:pass with space "))
	require.NoError(t, err)
	assert.Equal(t, base64.StdEncoding.EncodeToString(camo.DerivePSK("alice:pass with space ")), gotSpace)

	_, err = derivePSKFromReader(strings.NewReader("\r\n"))
	assert.Error(t, err)
}
