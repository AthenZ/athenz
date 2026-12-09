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

// Package key generates, encodes and parses the private keys used by SIA
// for X.509 service and role certificates: RSA (2048, 3072, 4096), EC (P-256, P-384, P-521) and ML-DSA.
package key

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
)

// Type identifies the private key algorithm used for X.509 certificates
type Type string

const (
	RSA2048 Type = "rsa-2048"
	RSA3072 Type = "rsa-3072"
	RSA4096 Type = "rsa-4096"
	EC256   Type = "ec-p256"
	EC384   Type = "ec-p384"
	EC521   Type = "ec-p521"
	MLDSA44 Type = "ml-dsa-44"
	MLDSA65 Type = "ml-dsa-65"
	MLDSA87 Type = "ml-dsa-87"

	// RSA is an alias for the default RSA key size (2048 bits)
	RSA = RSA2048
	// EC is an alias for the default EC curve (P-256)
	EC = EC256

	// Default key type if none is configured
	Default = RSA

	pemTypeRSA   = "RSA PRIVATE KEY"
	pemTypeEC    = "EC PRIVATE KEY"
	pemTypePKCS8 = "PRIVATE KEY"
)

// ParseType converts the configured key type value into a Type.
// An empty value returns the default RSA type. The value is case-insensitive.
// "rsa" is an alias for rsa-2048, "ec" and "ecdsa" are aliases for ec-p256
// and "ml-dsa" is an alias for ml-dsa-65.
func ParseType(value string) (Type, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "":
		return Default, nil
	case "rsa", "rsa-2048", "rsa2048":
		return RSA2048, nil
	case "rsa-3072", "rsa3072":
		return RSA3072, nil
	case "rsa-4096", "rsa4096":
		return RSA4096, nil
	case "ec", "ecdsa", "ec-p256", "ec-256", "p256":
		return EC256, nil
	case "ec-p384", "ec-384", "p384":
		return EC384, nil
	case "ec-p521", "ec-521", "p521":
		return EC521, nil
	case "ml-dsa", "ml-dsa-65", "mldsa65":
		return MLDSA65, nil
	case "ml-dsa-44", "mldsa44":
		return MLDSA44, nil
	case "ml-dsa-87", "mldsa87":
		return MLDSA87, nil
	default:
		return "", fmt.Errorf("unsupported key type: %q (supported: rsa, rsa-2048, rsa-3072, rsa-4096, ec, ec-p256, ec-p384, ec-p521, ml-dsa, ml-dsa-44, ml-dsa-65, ml-dsa-87)", value)
	}
}

// IsRSA returns true if the key type is one of the RSA key sizes
func (t Type) IsRSA() bool {
	return t == RSA2048 || t == RSA3072 || t == RSA4096
}

// IsEC returns true if the key type is one of the EC curves
func (t Type) IsEC() bool {
	return t == EC256 || t == EC384 || t == EC521
}

// IsMLDSA returns true if the key type is one of the ML-DSA parameter sets
func (t Type) IsMLDSA() bool {
	return t == MLDSA44 || t == MLDSA65 || t == MLDSA87
}

func (t Type) rsaBits() (int, bool) {
	switch t {
	case RSA2048:
		return 2048, true
	case RSA3072:
		return 3072, true
	case RSA4096:
		return 4096, true
	}
	return 0, false
}

func (t Type) curve() (elliptic.Curve, bool) {
	switch t {
	case EC256:
		return elliptic.P256(), true
	case EC384:
		return elliptic.P384(), true
	case EC521:
		return elliptic.P521(), true
	}
	return nil, false
}

func (t Type) mldsaParameters() (mldsa.Parameters, bool) {
	switch t {
	case MLDSA44:
		return mldsa.MLDSA44(), true
	case MLDSA65:
		return mldsa.MLDSA65(), true
	case MLDSA87:
		return mldsa.MLDSA87(), true
	}
	return mldsa.Parameters{}, false
}

// Generate creates a new private key of the given type
func Generate(t Type) (crypto.Signer, error) {
	if t == "" {
		t = Default
	}
	if bits, ok := t.rsaBits(); ok {
		return rsa.GenerateKey(rand.Reader, bits)
	}
	if curve, ok := t.curve(); ok {
		return ecdsa.GenerateKey(curve, rand.Reader)
	}
	if params, ok := t.mldsaParameters(); ok {
		return mldsa.GenerateKey(params)
	}
	return nil, fmt.Errorf("unsupported key type: %q", t)
}

// TypeOf returns the key type of the given private key
func TypeOf(key crypto.Signer) (Type, error) {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		switch k.N.BitLen() {
		case 2048:
			return RSA2048, nil
		case 3072:
			return RSA3072, nil
		case 4096:
			return RSA4096, nil
		}
	case *ecdsa.PrivateKey:
		switch k.Curve {
		case elliptic.P256():
			return EC256, nil
		case elliptic.P384():
			return EC384, nil
		case elliptic.P521():
			return EC521, nil
		}
	case *mldsa.PrivateKey:
		switch k.PublicKey().Parameters().String() {
		case mldsa.MLDSA44().String():
			return MLDSA44, nil
		case mldsa.MLDSA65().String():
			return MLDSA65, nil
		case mldsa.MLDSA87().String():
			return MLDSA87, nil
		}
	}
	return "", fmt.Errorf("unsupported private key type: %T", key)
}

// SignatureAlgorithm returns the x.509 signature algorithm to use
// for the CSR. The hash size follows the key strength: SHA-256 for
// RSA-2048 and P-256, SHA-384 for RSA-3072 and P-384, and SHA-512 for
// RSA-4096 and P-521. For ML-DSA it returns UnknownSignatureAlgorithm
// which lets crypto/x509 pick the algorithm that matches the key parameters
func SignatureAlgorithm(key crypto.Signer) x509.SignatureAlgorithm {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		switch {
		case k.N.BitLen() >= 4096:
			return x509.SHA512WithRSA
		case k.N.BitLen() >= 3072:
			return x509.SHA384WithRSA
		}
		return x509.SHA256WithRSA
	case *ecdsa.PrivateKey:
		switch k.Curve {
		case elliptic.P521():
			return x509.ECDSAWithSHA512
		case elliptic.P384():
			return x509.ECDSAWithSHA384
		}
		return x509.ECDSAWithSHA256
	}
	return x509.UnknownSignatureAlgorithm
}

// MarshalPEM encodes the private key in PEM format. RSA keys use
// PKCS#1 ("RSA PRIVATE KEY") for backward compatibility, EC keys
// use SEC 1 ("EC PRIVATE KEY") and ML-DSA keys use PKCS#8 ("PRIVATE KEY")
func MarshalPEM(key crypto.Signer) ([]byte, error) {
	var block *pem.Block
	switch k := key.(type) {
	case *rsa.PrivateKey:
		block = &pem.Block{Type: pemTypeRSA, Bytes: x509.MarshalPKCS1PrivateKey(k)}
	case *ecdsa.PrivateKey:
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return nil, err
		}
		block = &pem.Block{Type: pemTypeEC, Bytes: der}
	case *mldsa.PrivateKey:
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return nil, err
		}
		block = &pem.Block{Type: pemTypePKCS8, Bytes: der}
	default:
		return nil, fmt.Errorf("unsupported private key type: %T", key)
	}
	return pem.EncodeToMemory(block), nil
}

// ParsePEM decodes a PEM encoded private key in PKCS#1 (RSA),
// SEC 1 (EC) or PKCS#8 (RSA, EC or ML-DSA) format
func ParsePEM(pemBytes []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found")
	}
	switch block.Type {
	case pemTypeRSA:
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	case pemTypeEC:
		return x509.ParseECPrivateKey(block.Bytes)
	case pemTypePKCS8:
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		switch k := key.(type) {
		case *rsa.PrivateKey, *ecdsa.PrivateKey, *mldsa.PrivateKey:
			return k.(crypto.Signer), nil
		}
		return nil, fmt.Errorf("unsupported PKCS#8 private key type: %T", key)
	}
	return nil, fmt.Errorf("unsupported PEM block type: %q", block.Type)
}
