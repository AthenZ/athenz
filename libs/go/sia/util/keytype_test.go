//
// Copyright The Athenz Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

package util

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AthenZ/athenz/libs/go/sia/pki/key"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testKeyTypes = []key.Type{key.RSA, key.EC, key.MLDSA44, key.MLDSA65, key.MLDSA87}

func writeKeyFile(t *testing.T, dir string, privateKey crypto.Signer) string {
	keyFile := filepath.Join(dir, "service.key.pem")
	require.NoError(t, os.WriteFile(keyFile, GetPEMBlock(privateKey), 0600))
	return keyFile
}

func keyTypeOf(t *testing.T, privateKey crypto.Signer) key.Type {
	keyType, err := key.TypeOf(privateKey)
	require.NoError(t, err)
	return keyType
}

func TestGeneratePrivateKeyTypes(t *testing.T) {
	for _, keyType := range testKeyTypes {
		privateKey, err := GeneratePrivateKey(keyType)
		require.NoError(t, err, keyType)
		assert.Equal(t, keyType, keyTypeOf(t, privateKey))
	}
	privateKey, err := GeneratePrivateKey("")
	require.NoError(t, err)
	assert.Equal(t, key.RSA, keyTypeOf(t, privateKey))

	_, err = GeneratePrivateKey("dsa")
	assert.Error(t, err)
}

func TestPrivateKeyFromFileTypes(t *testing.T) {
	for _, keyType := range testKeyTypes {
		privateKey, err := GeneratePrivateKey(keyType)
		require.NoError(t, err)
		keyFile := writeKeyFile(t, t.TempDir(), privateKey)
		parsed, err := PrivateKeyFromFile(keyFile)
		require.NoError(t, err, keyType)
		assert.Equal(t, keyType, keyTypeOf(t, parsed))
		assert.Equal(t, PrivatePem(privateKey), PrivatePem(parsed))
	}
	_, err := PrivateKeyFromFile(filepath.Join(t.TempDir(), "missing.pem"))
	assert.Error(t, err)
}

func TestGetPEMBlockUnsupportedKey(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	assert.Nil(t, GetPEMBlock(edKey))
	assert.Equal(t, "", PrivatePem(edKey))
}

func TestPrivateKeyWithType(t *testing.T) {
	dir := t.TempDir()

	// missing file generates a key of the requested type
	privateKey, generated, err := PrivateKeyWithType(filepath.Join(dir, "missing.pem"), false, key.MLDSA65)
	require.NoError(t, err)
	assert.True(t, generated)
	assert.Equal(t, key.MLDSA65, keyTypeOf(t, privateKey))

	// existing key with matching type is returned as is
	keyFile := writeKeyFile(t, dir, privateKey)
	existing, generated, err := PrivateKeyWithType(keyFile, false, key.MLDSA65)
	require.NoError(t, err)
	assert.False(t, generated)
	assert.Equal(t, PrivatePem(privateKey), PrivatePem(existing))

	// rotation always generates a new key
	rotated, generated, err := PrivateKeyWithType(keyFile, true, key.MLDSA65)
	require.NoError(t, err)
	assert.True(t, generated)
	assert.NotEqual(t, PrivatePem(privateKey), PrivatePem(rotated))

	// existing key with a different type is replaced
	changed, generated, err := PrivateKeyWithType(keyFile, false, key.EC)
	require.NoError(t, err)
	assert.True(t, generated)
	assert.Equal(t, key.EC, keyTypeOf(t, changed))

	// empty key type accepts any existing key
	anyKey, generated, err := PrivateKeyWithType(keyFile, false, "")
	require.NoError(t, err)
	assert.False(t, generated)
	assert.Equal(t, key.MLDSA65, keyTypeOf(t, anyKey))

	anyKey, err = PrivateKey(keyFile, false)
	require.NoError(t, err)
	assert.Equal(t, key.MLDSA65, keyTypeOf(t, anyKey))

	// missing file with empty type generates an rsa key
	rsaKey, err := PrivateKey(filepath.Join(dir, "missing.pem"), false)
	require.NoError(t, err)
	assert.Equal(t, key.RSA, keyTypeOf(t, rsaKey))

	// invalid key type and invalid key file
	_, _, err = PrivateKeyWithType(keyFile, true, "dsa")
	assert.Error(t, err)
	_, _, err = PrivateKeyWithType(keyFile, false, "dsa")
	assert.Error(t, err)
	badFile := filepath.Join(dir, "bad.pem")
	require.NoError(t, os.WriteFile(badFile, []byte("bad"), 0600))
	_, _, err = PrivateKeyWithType(badFile, false, key.RSA)
	assert.Error(t, err)
}

func TestGenerateSvcCertCSRKeyTypes(t *testing.T) {
	expected := map[key.Type]x509.SignatureAlgorithm{
		key.RSA:     x509.SHA256WithRSA,
		key.EC:      x509.ECDSAWithSHA256,
		key.MLDSA44: x509.MLDSA44,
		key.MLDSA65: x509.MLDSA65,
		key.MLDSA87: x509.MLDSA87,
	}
	options := &SvcCertReqOptions{
		Country:    "US",
		OrgName:    "Athenz",
		Domain:     "athenz",
		Service:    "api",
		CommonName: "athenz.api",
		InstanceId: "i-0123",
		Provider:   "athenz.aws.us-west-2",
		ZtsDomains: []string{"zts.athenz.cloud"},
	}
	for _, keyType := range testKeyTypes {
		privateKey, err := GeneratePrivateKey(keyType)
		require.NoError(t, err)
		csrPem, err := GenerateSvcCertCSR(privateKey, options)
		require.NoError(t, err, keyType)
		block, _ := pem.Decode([]byte(csrPem))
		require.NotNil(t, block)
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		require.NoError(t, err, keyType)
		require.NoError(t, csr.CheckSignature(), keyType)
		assert.Equal(t, expected[keyType], csr.SignatureAlgorithm, keyType)
		assert.Equal(t, "athenz.api", csr.Subject.CommonName)
	}
}

func TestGenerateRoleCertCSRMLDSA(t *testing.T) {
	privateKey, err := GeneratePrivateKey(key.MLDSA65)
	require.NoError(t, err)
	csrPem, err := GenerateRoleCertCSR(privateKey, &RoleCertReqOptions{
		Domain:     "athenz",
		Service:    "api",
		RoleName:   "sports:role.readers",
		InstanceId: "i-0123",
		Provider:   "athenz.aws.us-west-2",
	})
	require.NoError(t, err)
	block, _ := pem.Decode([]byte(csrPem))
	require.NotNil(t, block)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	require.NoError(t, csr.CheckSignature())
	assert.Equal(t, x509.MLDSA65, csr.SignatureAlgorithm)
}

func selfSignedCertPem(t *testing.T, privateKey crypto.Signer) []byte {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "athenz.api"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, privateKey.Public(), privateKey)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestSaveServiceCertKeyKeyTypes(t *testing.T) {
	uid := ExecIdCommand("-u")
	gid := ExecIdCommand("-g")
	for _, keyType := range []key.Type{key.EC, key.MLDSA65} {
		dir := t.TempDir()
		keyFile := filepath.Join(dir, "athenz.api.key.pem")
		certFile := filepath.Join(dir, "athenz.api.cert.pem")
		privateKey, err := GeneratePrivateKey(keyType)
		require.NoError(t, err)
		keyPem := GetPEMBlock(privateKey)
		certPem := selfSignedCertPem(t, privateKey)

		// rotateKey must be true for the new key to be written to disk
		err = SaveServiceCertKey(keyPem, certPem, keyFile, certFile, "athenz.api", uid, gid, 0600, true, filepath.Join(dir, "backup"), false)
		require.NoError(t, err, keyType)

		saved, err := PrivateKeyFromFile(keyFile)
		require.NoError(t, err)
		assert.Equal(t, keyType, keyTypeOf(t, saved))
	}
}
