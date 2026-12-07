package ci

import (
	"context"
	"crypto/rand"
	"encoding/base64"

	"github.com/google/go-github/v68/github"
	"golang.org/x/crypto/nacl/box"
)

// PushSecret stores the deploy key as a GitHub Actions secret. GitHub
// accepts secrets only as a sealed box to the repository's public key.
func PushSecret(ctx context.Context, c *github.Client, owner, repo, name string, value []byte) error {
	pk, _, err := c.Actions.GetRepoPublicKey(ctx, owner, repo)
	if err != nil {
		return err
	}
	raw, err := base64.StdEncoding.DecodeString(pk.GetKey())
	if err != nil {
		return err
	}
	var peer [32]byte
	copy(peer[:], raw)
	sealed, err := box.SealAnonymous(nil, value, &peer, rand.Reader)
	if err != nil {
		return err
	}
	_, err = c.Actions.CreateOrUpdateRepoSecret(ctx, owner, repo, &github.EncryptedSecret{
		Name: name, KeyID: pk.GetKeyID(), EncryptedValue: base64.StdEncoding.EncodeToString(sealed),
	})
	return err
}
