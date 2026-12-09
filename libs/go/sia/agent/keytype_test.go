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

package agent

import (
	"crypto"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/AthenZ/athenz/libs/go/sia/agent/devel/ztsmock"
	sc "github.com/AthenZ/athenz/libs/go/sia/config"
	"github.com/AthenZ/athenz/libs/go/sia/pki/key"
	"github.com/AthenZ/athenz/libs/go/sia/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func keyFileType(t *testing.T, keyFile string) key.Type {
	privateKey, err := util.PrivateKeyFromFile(keyFile)
	require.NoError(t, err)
	keyType, err := key.TypeOf(privateKey)
	require.NoError(t, err)
	return keyType
}

func certPublicKeyMatches(t *testing.T, certFile, keyFile string) {
	certPem, err := os.ReadFile(certFile)
	require.NoError(t, err)
	cert, err := util.ParseCertificate(string(certPem))
	require.NoError(t, err)
	privateKey, err := util.PrivateKeyFromFile(keyFile)
	require.NoError(t, err)
	assert.True(t, privateKey.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(cert.PublicKey))
}

func TestRegisterInstanceMLDSA(test *testing.T) {
	siaDir := test.TempDir()
	keyFile := fmt.Sprintf("%s/athenz.hockey.key.pem", siaDir)
	certFile := fmt.Sprintf("%s/athenz.hockey.cert.pem", siaDir)

	opts := &sc.Options{
		Domain: "athenz",
		Services: []sc.Service{
			{
				Name:          "hockey",
				Uid:           util.ExecIdCommand("-u"),
				Gid:           util.ExecIdCommand("-g"),
				KeyType:       key.MLDSA65,
				X509SignerKey: "host_x509_ml_dsa",
			},
		},
		KeyDir:           siaDir,
		CertDir:          siaDir,
		AthenzCACertFile: fmt.Sprintf("%s/ca.cert.pem", siaDir),
		ZTSCloudDomains:  []string{"zts-aws-cloud"},
		Region:           "us-west-2",
		InstanceId:       "pod-1234",
		Provider:         TestProvider{Name: "athenz.aws.us-west-2"},
	}

	err := RegisterInstance("http://127.0.0.1:5084/zts/v1", opts, false)
	require.NoError(test, err)
	assert.Equal(test, key.MLDSA65, keyFileType(test, keyFile))
	certPublicKeyMatches(test, certFile, keyFile)
	assert.Equal(test, "host_x509_ml_dsa", ztsmock.LastX509CertSignerKeyId("register"))
}

func TestRegisterInstanceDefaultSignerKeyId(test *testing.T) {
	siaDir := test.TempDir()
	opts := &sc.Options{
		Domain: "athenz",
		Services: []sc.Service{
			{
				Name:    "hockey",
				Uid:     util.ExecIdCommand("-u"),
				Gid:     util.ExecIdCommand("-g"),
				KeyType: key.EC,
			},
		},
		KeyDir:           siaDir,
		CertDir:          siaDir,
		AthenzCACertFile: fmt.Sprintf("%s/ca.cert.pem", siaDir),
		ZTSCloudDomains:  []string{"zts-aws-cloud"},
		Region:           "us-west-2",
		InstanceId:       "pod-1234",
		Provider:         TestProvider{Name: "athenz.aws.us-west-2"},
	}

	err := RegisterInstance("http://127.0.0.1:5084/zts/v1", opts, false)
	require.NoError(test, err)
	assert.Equal(test, key.EC, keyFileType(test, fmt.Sprintf("%s/athenz.hockey.key.pem", siaDir)))
	assert.Equal(test, "", ztsmock.LastX509CertSignerKeyId("register"))
}

func TestRefreshInstanceKeyTypeChange(test *testing.T) {
	opts, certFile := refreshServiceCertSetup(test)
	require.NotNil(test, opts)
	keyFile := filepath.Join(opts.KeyDir, "athenz.hockey.key.pem")
	require.Equal(test, key.RSA, keyFileType(test, keyFile))

	opts.BackupDir = filepath.Join(opts.KeyDir, "backup")
	opts.Services[0].KeyType = key.MLDSA87
	opts.Services[0].X509SignerKey = "host_x509_ml_dsa"

	err := RefreshInstance("http://127.0.0.1:5084/zts/v1", opts)
	require.NoError(test, err)

	// the rsa key was replaced by an ml-dsa key that matches the new certificate
	assert.Equal(test, key.MLDSA87, keyFileType(test, keyFile))
	certPublicKeyMatches(test, certFile, keyFile)
	assert.Equal(test, "host_x509_ml_dsa", ztsmock.LastX509CertSignerKeyId("refresh"))

	// the old key and certificate were backed up
	_, err = os.Stat(filepath.Join(opts.BackupDir, "athenz.hockey.key.pem"))
	assert.NoError(test, err)

	// a second refresh keeps the existing ml-dsa key
	before, err := os.ReadFile(keyFile)
	require.NoError(test, err)
	err = RefreshInstance("http://127.0.0.1:5084/zts/v1", opts)
	require.NoError(test, err)
	after, err := os.ReadFile(keyFile)
	require.NoError(test, err)
	assert.Equal(test, string(before), string(after))
}

func TestRefreshInstanceUnspecifiedKeyTypeKeepsKey(test *testing.T) {
	opts, certFile := refreshServiceCertSetup(test)
	require.NotNil(test, opts)
	keyFile := filepath.Join(opts.KeyDir, "athenz.hockey.key.pem")
	opts.BackupDir = filepath.Join(opts.KeyDir, "backup")

	// replace the service key with a stronger key than the default
	for _, existingType := range []key.Type{key.RSA3072, key.RSA4096, key.EC384} {
		privateKey, err := util.GeneratePrivateKey(existingType)
		require.NoError(test, err)
		require.NoError(test, os.RemoveAll(keyFile))
		require.NoError(test, os.WriteFile(keyFile, []byte(util.PrivatePem(privateKey)), 0400))

		opts.Services[0].KeyType = ""
		err = RefreshInstance("http://127.0.0.1:5084/zts/v1", opts)
		require.NoError(test, err)

		// no key type was requested so the existing key is not downgraded
		assert.Equal(test, existingType, keyFileType(test, keyFile))
		certPublicKeyMatches(test, certFile, keyFile)
	}
}

func TestRoleCertificateRequestKeyType(test *testing.T) {
	opts, _ := refreshServiceCertSetup(test)
	require.NotNil(test, opts)
	siaDir := opts.KeyDir
	roleCertFile := filepath.Join(siaDir, "testrole.cert.pem")
	roleKeyFile := filepath.Join(siaDir, "testrole.key.pem")

	opts.GenerateRoleKey = true
	opts.BackupDir = filepath.Join(siaDir, "backup")
	opts.Roles = []sc.Role{
		{
			Name:             "athenz:role.writers",
			Service:          "hockey",
			Uid:              util.ExecIdCommand("-u"),
			Gid:              util.ExecIdCommand("-g"),
			RoleCertFilename: roleCertFile,
			RoleKeyFilename:  roleKeyFile,
			FileMode:         0400,
			KeyType:          key.EC,
			X509SignerKey:    "role_x509_ec",
		},
	}

	// first request uses the service key since there is no role key yet
	_, failures := GetRoleCertificates("http://127.0.0.1:5084/zts/v1", opts)
	require.Empty(test, failures)
	assert.Equal(test, "role_x509_ec", ztsmock.LastX509CertSignerKeyId("rolecert"))
	assert.Equal(test, key.RSA, keyFileType(test, roleKeyFile))

	// the next request replaces the rsa role key with an ec key
	_, failures = GetRoleCertificates("http://127.0.0.1:5084/zts/v1", opts)
	require.Empty(test, failures)
	assert.Equal(test, key.EC, keyFileType(test, roleKeyFile))
	certPublicKeyMatches(test, roleCertFile, roleKeyFile)
}

func TestRoleKeyWithType(test *testing.T) {
	dir := test.TempDir()
	svcKey, err := util.GeneratePrivateKey(key.MLDSA65)
	require.NoError(test, err)
	svcKeyFile := filepath.Join(dir, "svc.key.pem")
	require.NoError(test, os.WriteFile(svcKeyFile, util.GetPEMBlock(svcKey), 0600))
	roleKeyFile := filepath.Join(dir, "role.key.pem")

	// no role key: the service key is returned
	privateKey, generated, err := RoleKeyWithType(false, roleKeyFile, svcKeyFile, key.MLDSA65)
	require.NoError(test, err)
	assert.False(test, generated)
	assert.Equal(test, util.PrivatePem(svcKey), util.PrivatePem(privateKey))

	// rotation generates a new key of the requested type
	privateKey, generated, err = RoleKeyWithType(true, roleKeyFile, svcKeyFile, key.EC)
	require.NoError(test, err)
	assert.True(test, generated)
	keyType, _ := key.TypeOf(privateKey)
	assert.Equal(test, key.EC, keyType)

	// existing role key of a different type is replaced
	require.NoError(test, os.WriteFile(roleKeyFile, util.GetPEMBlock(svcKey), 0600))
	privateKey, generated, err = RoleKeyWithType(false, roleKeyFile, svcKeyFile, key.EC)
	require.NoError(test, err)
	assert.True(test, generated)
	keyType, _ = key.TypeOf(privateKey)
	assert.Equal(test, key.EC, keyType)

	// RoleKey keeps the existing behavior and accepts any key type
	privateKey, err = RoleKey(false, roleKeyFile, svcKeyFile)
	require.NoError(test, err)
	keyType, _ = key.TypeOf(privateKey)
	assert.Equal(test, key.MLDSA65, keyType)

	_, _, err = RoleKeyWithType(true, roleKeyFile, svcKeyFile, "dsa")
	assert.Error(test, err)
}

func TestRefreshInstanceKeyTypeChangeSharedRoleKey(test *testing.T) {
	opts, certFile := refreshServiceCertSetup(test)
	require.NotNil(test, opts)
	keyFile := filepath.Join(opts.KeyDir, "athenz.hockey.key.pem")
	require.Equal(test, key.RSA, keyFileType(test, keyFile))

	// role certificates share the service key so the key type must not change
	opts.GenerateRoleKey = false
	opts.Roles = []sc.Role{{Name: "athenz:role.readers", Service: opts.Services[0].Name}}
	opts.Services[0].KeyType = key.MLDSA87

	before, err := os.ReadFile(keyFile)
	require.NoError(test, err)
	err = RefreshInstance("http://127.0.0.1:5084/zts/v1", opts)
	require.NoError(test, err)
	after, err := os.ReadFile(keyFile)
	require.NoError(test, err)
	assert.Equal(test, string(before), string(after))
	assert.Equal(test, key.RSA, keyFileType(test, keyFile))
	certPublicKeyMatches(test, certFile, keyFile)
}

func TestServiceKeyType(test *testing.T) {
	keyFile := filepath.Join(test.TempDir(), "svc.key.pem")
	svc := sc.Service{Name: "api", KeyType: key.MLDSA65}
	opts := &sc.Options{}
	assert.Equal(test, key.MLDSA65, serviceKeyType(svc, keyFile, opts))

	// roles for other services or with their own keys do not block the change
	opts.Roles = []sc.Role{{Name: "athenz:role.readers", Service: "backend"}}
	assert.Equal(test, key.MLDSA65, serviceKeyType(svc, keyFile, opts))
	opts.Roles = []sc.Role{{Name: "athenz:role.readers", Service: "api"}}
	opts.GenerateRoleKey = true
	assert.Equal(test, key.MLDSA65, serviceKeyType(svc, keyFile, opts))

	// shared key keeps the existing key, with or without a key file present
	opts.GenerateRoleKey = false
	assert.Equal(test, key.Type(""), serviceKeyType(svc, keyFile, opts))
	privateKey, err := util.GeneratePrivateKey(key.RSA)
	require.NoError(test, err)
	require.NoError(test, os.WriteFile(keyFile, []byte(util.PrivatePem(privateKey)), 0400))
	assert.Equal(test, key.Type(""), serviceKeyType(svc, keyFile, opts))

	// no key type configured is returned as is
	svc.KeyType = ""
	assert.Equal(test, key.Type(""), serviceKeyType(svc, keyFile, opts))
}
