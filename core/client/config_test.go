package client

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigVerifyAndFillQUICWindows(t *testing.T) {
	addr := &net.UDPAddr{IP: net.ParseIP("198.51.100.1"), Port: 443}

	t.Run("default non-PPP windows", func(t *testing.T) {
		cfg := &Config{ServerAddr: addr}
		require.NoError(t, cfg.verifyAndFill())
		assert.Equal(t, uint64(defaultStreamReceiveWindow), cfg.QUICConfig.InitialStreamReceiveWindow)
		assert.Equal(t, uint64(defaultStreamReceiveWindow), cfg.QUICConfig.MaxStreamReceiveWindow)
		assert.Equal(t, uint64(defaultConnReceiveWindow), cfg.QUICConfig.InitialConnectionReceiveWindow)
		assert.Equal(t, uint64(defaultConnReceiveWindow), cfg.QUICConfig.MaxConnectionReceiveWindow)
	})

	t.Run("default PPP datagram windows", func(t *testing.T) {
		cfg := &Config{ServerAddr: addr, PPPMode: true}
		require.NoError(t, cfg.verifyAndFill())
		assert.Equal(t, uint64(defaultPPPStreamReceiveWindow), cfg.QUICConfig.InitialStreamReceiveWindow)
		assert.Equal(t, uint64(defaultPPPStreamReceiveWindow), cfg.QUICConfig.MaxStreamReceiveWindow)
		assert.Equal(t, uint64(defaultPPPConnReceiveWindow), cfg.QUICConfig.InitialConnectionReceiveWindow)
		assert.Equal(t, uint64(defaultPPPConnReceiveWindow), cfg.QUICConfig.MaxConnectionReceiveWindow)
	})

	t.Run("explicit windows preserved in PPP mode", func(t *testing.T) {
		cfg := &Config{
			ServerAddr: addr,
			PPPMode:    true,
			QUICConfig: QUICConfig{
				InitialStreamReceiveWindow:     1048576,
				MaxStreamReceiveWindow:         2097152,
				InitialConnectionReceiveWindow: 3145728,
				MaxConnectionReceiveWindow:     4194304,
			},
		}
		require.NoError(t, cfg.verifyAndFill())
		assert.Equal(t, uint64(1048576), cfg.QUICConfig.InitialStreamReceiveWindow)
		assert.Equal(t, uint64(2097152), cfg.QUICConfig.MaxStreamReceiveWindow)
		assert.Equal(t, uint64(3145728), cfg.QUICConfig.InitialConnectionReceiveWindow)
		assert.Equal(t, uint64(4194304), cfg.QUICConfig.MaxConnectionReceiveWindow)
	})
}
