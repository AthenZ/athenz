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

package key

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var allTypes = []Type{RSA2048, RSA3072, RSA4096, EC256, EC384, EC521, MLDSA44, MLDSA65, MLDSA87}

func TestParseType(t *testing.T) {
	tests := map[string]Type{
		"":          RSA,
		"rsa":       RSA,
		"RSA":       RSA,
		"ec":        EC,
		"ecdsa":     EC,
		" EC ":      EC,
		"rsa-2048":  RSA2048,
		"rsa2048":   RSA2048,
		"rsa-3072":  RSA3072,
		"RSA3072":   RSA3072,
		"rsa-4096":  RSA4096,
		"rsa4096":   RSA4096,
		"ec-p256":   EC256,
		"p256":      EC256,
		"ec-256":    EC256,
		"ec-p384":   EC384,
		"p384":      EC384,
		"ec-384":    EC384,
		"ec-p521":   EC521,
		"p521":      EC521,
		"ec-521":    EC521,
		"ml-dsa":    MLDSA65,
		"ML-DSA-65": MLDSA65,
		"mldsa65":   MLDSA65,
		"ml-dsa-44": MLDSA44,
		"mldsa44":   MLDSA44,
		"ml-dsa-87": MLDSA87,
		"mldsa87":   MLDSA87,
	}
	for value, expected := range tests {
		keyType, err := ParseType(value)
		require.NoError(t, err, value)
		assert.Equal(t, expected, keyType, value)
	}
	_, err := ParseType("dsa")
	assert.Error(t, err)
}

func TestDefaultAliases(t *testing.T) {
	assert.Equal(t, RSA2048, RSA)
	assert.Equal(t, EC256, EC)
	assert.Equal(t, RSA, Default)
}

func TestIsRSAAndIsEC(t *testing.T) {
	for _, keyType := range allTypes {
		assert.Equal(t, keyType == RSA2048 || keyType == RSA3072 || keyType == RSA4096, keyType.IsRSA(), keyType)
		assert.Equal(t, keyType == EC256 || keyType == EC384 || keyType == EC521, keyType.IsEC(), keyType)
	}
}

func TestIsMLDSA(t *testing.T) {
	assert.False(t, RSA.IsMLDSA())
	assert.False(t, EC.IsMLDSA())
	assert.True(t, MLDSA44.IsMLDSA())
	assert.True(t, MLDSA65.IsMLDSA())
	assert.True(t, MLDSA87.IsMLDSA())
}

func TestGenerateTypeOfAndPEMRoundTrip(t *testing.T) {
	for _, keyType := range allTypes {
		privateKey, err := Generate(keyType)
		require.NoError(t, err, keyType)

		actualType, err := TypeOf(privateKey)
		require.NoError(t, err, keyType)
		assert.Equal(t, keyType, actualType)

		pemBytes, err := MarshalPEM(privateKey)
		require.NoError(t, err, keyType)

		parsed, err := ParsePEM(pemBytes)
		require.NoError(t, err, keyType)
		parsedType, err := TypeOf(parsed)
		require.NoError(t, err, keyType)
		assert.Equal(t, keyType, parsedType)
		assert.True(t, parsed.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(privateKey.Public()), keyType)
	}
}

func TestGenerateDefaultAndUnknown(t *testing.T) {
	privateKey, err := Generate("")
	require.NoError(t, err)
	_, ok := privateKey.(*rsa.PrivateKey)
	assert.True(t, ok)

	_, err = Generate("dsa")
	assert.Error(t, err)
}

func TestGenerateKeyParameters(t *testing.T) {
	rsaBits := map[Type]int{RSA2048: 2048, RSA3072: 3072, RSA4096: 4096}
	for keyType, bits := range rsaBits {
		privateKey, err := Generate(keyType)
		require.NoError(t, err)
		assert.Equal(t, bits, privateKey.(*rsa.PrivateKey).N.BitLen(), keyType)
	}
	curves := map[Type]elliptic.Curve{EC256: elliptic.P256(), EC384: elliptic.P384(), EC521: elliptic.P521()}
	for keyType, curve := range curves {
		privateKey, err := Generate(keyType)
		require.NoError(t, err)
		assert.Equal(t, curve, privateKey.(*ecdsa.PrivateKey).Curve, keyType)
	}
}

func TestTypeOfUnsupportedSizes(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	_, err = TypeOf(rsaKey)
	assert.Error(t, err)

	ecKey, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	require.NoError(t, err)
	_, err = TypeOf(ecKey)
	assert.Error(t, err)
}

func TestPEMBlockTypes(t *testing.T) {
	expected := map[Type]string{
		RSA2048: "RSA PRIVATE KEY",
		RSA3072: "RSA PRIVATE KEY",
		RSA4096: "RSA PRIVATE KEY",
		EC256:   "EC PRIVATE KEY",
		EC384:   "EC PRIVATE KEY",
		EC521:   "EC PRIVATE KEY",
		MLDSA65: "PRIVATE KEY",
	}
	for keyType, blockType := range expected {
		privateKey, err := Generate(keyType)
		require.NoError(t, err)
		pemBytes, err := MarshalPEM(privateKey)
		require.NoError(t, err)
		block, _ := pem.Decode(pemBytes)
		require.NotNil(t, block)
		assert.Equal(t, blockType, block.Type)
	}
}

func TestParsePEMPKCS8RSAAndEC(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	for _, privateKey := range []crypto.Signer{rsaKey, ecKey} {
		der, err := x509.MarshalPKCS8PrivateKey(privateKey)
		require.NoError(t, err)
		parsed, err := ParsePEM(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		require.NoError(t, err)
		assert.IsType(t, privateKey, parsed)
	}
}

func TestParsePEMErrors(t *testing.T) {
	_, err := ParsePEM([]byte("not a pem"))
	assert.Error(t, err)

	_, err = ParsePEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1}}))
	assert.Error(t, err)

	_, err = ParsePEM(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}}))
	assert.Error(t, err)

	// ed25519 is valid PKCS#8 but not supported for SIA certificates
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(edKey)
	require.NoError(t, err)
	_, err = ParsePEM(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	assert.Error(t, err)
}

func TestTypeOfAndMarshalUnsupported(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, err = TypeOf(edKey)
	assert.Error(t, err)
	_, err = MarshalPEM(edKey)
	assert.Error(t, err)
	assert.Equal(t, x509.UnknownSignatureAlgorithm, SignatureAlgorithm(edKey))
}

func TestCSRWithEachKeyType(t *testing.T) {
	expectedAlgorithm := map[Type]string{
		RSA2048: "SHA256-RSA",
		RSA3072: "SHA384-RSA",
		RSA4096: "SHA512-RSA",
		EC256:   "ECDSA-SHA256",
		EC384:   "ECDSA-SHA384",
		EC521:   "ECDSA-SHA512",
		MLDSA44: "ML-DSA-44",
		MLDSA65: "ML-DSA-65",
		MLDSA87: "ML-DSA-87",
	}
	for _, keyType := range allTypes {
		privateKey, err := Generate(keyType)
		require.NoError(t, err)
		template := x509.CertificateRequest{
			Subject:            pkix.Name{CommonName: "athenz.api"},
			SignatureAlgorithm: SignatureAlgorithm(privateKey),
		}
		der, err := x509.CreateCertificateRequest(rand.Reader, &template, privateKey)
		require.NoError(t, err, keyType)
		csr, err := x509.ParseCertificateRequest(der)
		require.NoError(t, err, keyType)
		require.NoError(t, csr.CheckSignature(), keyType)
		assert.True(t, strings.EqualFold(expectedAlgorithm[keyType], csr.SignatureAlgorithm.String()),
			"%s: %s", keyType, csr.SignatureAlgorithm.String())
	}
}

func TestMarshalPEMEncodingErrors(t *testing.T) {
	// an EC key on a curve without an OID cannot be encoded
	ecKey := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{Curve: &elliptic.CurveParams{Name: "custom", BitSize: 256}, X: big.NewInt(1), Y: big.NewInt(1)},
		D:         big.NewInt(1),
	}
	_, err := MarshalPEM(ecKey)
	assert.Error(t, err)
}
