package cmd

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	camo "github.com/apernet/hysteria/extras/v2/camouflage"
)

var derivePSKCmd = &cobra.Command{
	Use:    "derive-psk",
	Short:  "Derive a base64 camouflage PSK from a credential on stdin",
	Hidden: true,
	Args:   cobra.NoArgs,
	RunE:   runDerivePSKCmd,
}

func init() {
	rootCmd.AddCommand(derivePSKCmd)
}

func derivePSKFromReader(r io.Reader) (string, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 4096))
	if err != nil {
		return "", err
	}
	cred := strings.TrimRight(string(raw), "\r\n")
	if cred == "" {
		return "", errors.New("empty credential")
	}
	return base64.StdEncoding.EncodeToString(camo.DerivePSK(cred)), nil
}

func runDerivePSKCmd(cmd *cobra.Command, args []string) error {
	psk, err := derivePSKFromReader(os.Stdin)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(cmd.OutOrStdout(), psk)
	return err
}
