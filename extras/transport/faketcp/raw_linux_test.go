//go:build linux

package faketcp

import (
	"errors"
	"net"
	"syscall"
	"testing"
	"time"

	camo "github.com/apernet/hysteria/extras/v2/camouflage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLinuxRawSocketLoopbackRoundTrip(t *testing.T) {
	// Pick a free TCP port first, then hand it to ListenServer.
	probeLn, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	port := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	psk := camo.DerivePSK("linux:rawsock")
	srvAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	srv, err := ListenServer(srvAddr, ServerConfig{Secrets: [][]byte{psk}})
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			t.Skipf("skipping raw socket loopback test without CAP_NET_RAW: %v", err)
		}
		require.NoError(t, err)
	}
	defer srv.Close()

	cli, err := DialClient(srvAddr, ClientConfig{
		FakeSNI: "www.bing.com",
		PSK:     psk,
	})
	require.NoError(t, err)
	defer cli.Close()

	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		_ = srv.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, addr, rerr := srv.ReadFrom(buf)
		if rerr != nil {
			done <- rerr
			return
		}
		_, werr := srv.WriteTo(append([]byte("echo:"), buf[:n]...), addr)
		done <- werr
	}()

	msg := []byte("real-linux-rawsock-payload")
	_, err = cli.WriteTo(msg, srvAddr)
	require.NoError(t, err)

	rx := make([]byte, 2048)
	require.NoError(t, cli.SetReadDeadline(time.Now().Add(3*time.Second)))
	n, _, err := cli.ReadFrom(rx)
	require.NoError(t, err)
	assert.Equal(t, "echo:real-linux-rawsock-payload", string(rx[:n]))
	require.NoError(t, <-done)
}
