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

package options

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/AthenZ/athenz/libs/go/sia/access/config"
	sc "github.com/AthenZ/athenz/libs/go/sia/config"
	"github.com/AthenZ/athenz/libs/go/sia/pki/key"
	"github.com/AthenZ/athenz/libs/go/sia/ssh/hostkey"
	"github.com/AthenZ/athenz/libs/go/sia/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const iamJson = `{
  "Code" : "Success",
  "LastUpdated" : "2019-05-06T15:35:48Z",
  "InstanceProfileArn" : "arn:aws:iam::123456789012:instance-profile/athenz.hockey-service",
  "InstanceProfileId" : "XXXXPROFILEIDYYYY"
}`

const iamAccessProfileJson = `{
  "Code" : "Success",
  "LastUpdated" : "2019-05-06T15:35:48Z",
  "InstanceProfileArn" : "arn:aws:iam::123456789012:instance-profile/athenz.hockey-service@test-profile",
  "InstanceProfileId" : "XXXXPROFILEIDYYYY"
}`

const iamAccessProfileJsonServiceNameOnly = `{
  "Code" : "Success",
  "LastUpdated" : "2019-05-06T15:35:48Z",
  "InstanceProfileArn" : "arn:aws:iam::123456789012:instance-profile/hockey-service@test-profile",
  "InstanceProfileId" : "XXXXPROFILEIDYYYY"
}`

func getConfig(fileName, roleSuffix, metaEndPoint string, useRegionalSTS bool, region string) (*sc.Config, *sc.ConfigAccount, error) {

	provider := MockAWSProvider{
		Name:     fmt.Sprintf("athenz.aws.us-west-2"),
		Hostname: "",
	}
	// Parse config bytes first, and if that fails, load values from Instance Profile and IAM info
	cfg, cfgAccount, err := InitFileConfig(fileName, metaEndPoint, useRegionalSTS, region, "", provider)
	if err != nil {
		log.Printf("unable to parse configuration file, error: %v\n", err)
		// if we do not have a configuration file, we're going
		// to use fallback to <domain>.<service>-service
		// naming structure
		log.Println("trying to determine service name from profile arn...")
		cfgAccount, _, err = InitProfileConfig(metaEndPoint, roleSuffix, "@")
		if err != nil {
			return nil, nil, fmt.Errorf("config non-parsable and unable to determine service name from profile arn, error: %v", err)
		}
	}
	return cfg, cfgAccount, nil
}

func getAccessProfileConfig(fileName, metaEndPoint string) (*sc.ConfigAccount, *sc.AccessProfileConfig, error) {
	// Parse config bytes first, and if that fails, load values from Instance Profile and IAM info
	profileConfig, err := InitAccessProfileFileConfig(fileName)
	var configAccount *sc.ConfigAccount = nil
	if err != nil {
		log.Printf("unable to parse configuration file, error: %v\n", err)
		log.Println("trying to determine profile name from instance profile arn...")
		configAccount, profileConfig, err = InitProfileConfig(metaEndPoint, "-service", "@")
		if err != nil {
			return nil, nil, fmt.Errorf("config non-parsable and unable to determine profile name from profile arn, error: %v", err)
		}
	}

	return configAccount, profileConfig, nil
}

func assertService(expected sc.Service, actual sc.Service) bool {
	log.Printf("expected: %+v\n", expected)
	log.Printf("actual: %+v\n", actual)
	return expected.Name == actual.Name &&
		expected.User == actual.User &&
		expected.Uid == actual.Uid &&
		expected.Group == actual.Group &&
		expected.Gid == actual.Gid &&
		expected.KeyFilename == actual.KeyFilename &&
		expected.CertFilename == actual.CertFilename &&
		expected.Threshold == actual.Threshold
}

func assertInServices(svcs []sc.Service, actual sc.Service) bool {
	log.Printf("svcs passed: %+v\n", svcs)
	log.Printf("actual: %+v\n", actual)
	for _, s := range svcs {
		if s.Name == actual.Name && s.User == actual.User && s.Uid == actual.Uid && s.Group == actual.Group && s.Gid == actual.Gid && s.KeyFilename == actual.KeyFilename && s.CertFilename == actual.CertFilename && s.Threshold == actual.Threshold {
			return true
		}

	}
	return false
}

func getUid(name string) int {
	u, _ := user.Lookup(name)
	i, _ := strconv.Atoi(u.Uid)
	return i
}

func getUserGid(name string) int {
	u, _ := user.Lookup(name)
	i, _ := strconv.Atoi(u.Gid)
	return i
}

func getGid(t *testing.T, group string) int {
	out, err := os.ReadFile("/etc/group")
	require.Nil(t, err)

	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.Split(strings.Trim(line, "\r"), ":")
		if parts[0] == group {
			gid, err := strconv.Atoi(parts[2])
			require.Nil(t, err)
			return gid
		}
	}

	require.FailNow(t, fmt.Sprintf("Unable to find group: %q", group))
	return 0
}

// TestOptionsNoConfig tests the scenario when there is no /etc/sia/sia_config, the system uses profile arn
func TestOptionsNoConfig(t *testing.T) {
	// Mock the metadata endpoints
	router := http.NewServeMux()
	router.HandleFunc("/latest/meta-data/iam/info", func(w http.ResponseWriter, r *http.Request) {
log.Println("Called /latest/meta-data/iam/info")
		io.WriteString(w, iamJson)
	})

	metaServer := httptest.NewServer(router)
	defer metaServer.Close()

	cfg, cfgAccount, _ := getConfig("data/sia_empty_config", "-service", metaServer.URL, false, "us-west-2")
	opts, e := setOptions(cfg, cfgAccount, nil, "/var/lib/sia", "1.0.0")
	require.Nilf(t, e, "error should be empty, error: %v", e)
	require.NotNil(t, opts, "should be able to get Options")

	// Make sure one service is set
	assert.Equal(t, 1, len(opts.Services))
	assert.Equal(t, "athenz", opts.Domain)
	assert.Equal(t, "athenz.hockey", opts.Name)
	assert.True(t, assertService(opts.Services[0], sc.Service{Name: "hockey", Uid: idCommandId("-u"), Gid: idCommandId("-g"), FileMode: 288, Threshold: sc.DefaultThreshold}))
	assert.Equal(t, sc.DefaultThreshold, opts.Threshold)
	assert.Equal(t, sc.DefaultThreshold, opts.SshThreshold)
	assert.False(t, opts.FileDirectUpdate)
	assert.Equal(t, "/var/lib/sia/keys", opts.KeyDir)
	assert.Equal(t, "/var/lib/sia/certs", opts.CertDir)
	assert.Equal(t, "/var/lib/sia/tokens", opts.TokenDir)
	assert.Equal(t, "/var/lib/sia/backup", opts.BackupDir)
	assert.Equal(t, 2, opts.FailCountForExit)
}

// TestOptionsNoProfileConfig tests the scenario when there is no /etc/sia/profile_config, the system uses instance profile arn
func TestOptionsNoProfileConfig(t *testing.T) {
	// Mock the metadata endpoints
	router := http.NewServeMux()
	router.HandleFunc("/latest/meta-data/iam/info", func(w http.ResponseWriter, r *http.Request) {
log.Println("Called /latest/meta-data/iam/info")
		io.WriteString(w, iamAccessProfileJson)
	})

	metaServer := httptest.NewServer(router)
	defer metaServer.Close()

	configAccount, profileConfig, err := getAccessProfileConfig("data/profile_config.empty", metaServer.URL)
	require.Nilf(t, err, "error should be empty, error: %v", err)

	opts, e := setOptions(nil, configAccount, profileConfig, "/tmp", "1.0.0")
	require.Nilf(t, e, "error should be empty, error: %v", e)
	require.NotNil(t, opts, "should be able to get Options")

	// Make sure one service is set
	assert.True(t, len(opts.Services) == 1)
	assert.True(t, opts.Domain == "athenz")
	assert.True(t, opts.Name == "athenz.hockey")
	assert.Equal(t, opts.Profile, "test-profile")

	assert.Equal(t, opts.Threshold, sc.DefaultThreshold)
	assert.Equal(t, opts.SshThreshold, sc.DefaultThreshold)
}

// TestOptionsWithProfileConfig test the scenario when profile config file is present
func TestOptionsWithProfileConfig(t *testing.T) {
	_, profileConfig, _ := getAccessProfileConfig("data/profile_config", "http://localhost:80")
	cfg, cfgAccount, _ := getConfig("data/sia_config", "-service", "http://localhost:80", false, "us-west-2")
	opts, e := setOptions(cfg, cfgAccount, profileConfig, "/tmp", "1.0.0")
	require.Nilf(t, e, "error should be empty, error: %v", e)
	require.NotNil(t, opts, "should be able to get Options")
	assert.Equal(t, 1440, opts.RefreshInterval)
	assert.Empty(t, opts.ZTSRegion)

	// Make sure profile is correct
	assert.Equal(t, "zts-profile", opts.Profile)
	assert.Empty(t, opts.ProfileRestrictTo)

	// Make sure services are set
	assert.Equal(t, 3, len(opts.Services))
	assert.Equal(t, "athenz", opts.Domain)
	assert.Equal(t, "athenz.api", opts.Name)

	// Zeroth service should be the one from "service" key, the remaining are from "services" in no particular order
	assert.True(t, assertService(opts.Services[0], sc.Service{Name: "api", User: "nobody", Uid: getUid("nobody"), Gid: getUserGid("nobody"), FileMode: 288, Threshold: sc.DefaultThreshold}))
	assert.True(t, assertInServices(opts.Services[1:], sc.Service{Name: "ui", User: "root", Uid: 0, Gid: 0, FileMode: 288, Threshold: sc.DefaultThreshold}))
	assert.True(t, assertInServices(opts.Services[1:], sc.Service{Name: "yamas", User: "nobody", Uid: getUid("nobody"), Group: "sys", Gid: getGid(t, "sys"), Threshold: sc.DefaultThreshold}))

	assert.Equal(t, sc.DefaultThreshold, opts.SshThreshold)
	assert.Equal(t, sc.DefaultThreshold, opts.Threshold)
	assert.Equal(t, "host1.athenz.io,host2.athenz.io", opts.SshPrincipals)
}

// TestOptionsWithProfileConfigAndProfileTag test the scenario when profile config file is present anbd has profile tag key
func TestOptionsWithProfileConfigAndProfileRestrictTo(t *testing.T) {
	_, profileConfig, _ := getAccessProfileConfig("data/profile_config_tag_key", "http://localhost:80")
	cfg, cfgAccount, _ := getConfig("data/sia_config", "-service", "http://localhost:80", false, "us-west-2")
	opts, e := setOptions(cfg, cfgAccount, profileConfig, "/tmp", "1.0.0")
	require.Nilf(t, e, "error should be empty, error: %v", e)
	require.NotNil(t, opts, "should be able to get Options")
	assert.True(t, opts.RefreshInterval == 1440)
	assert.True(t, opts.ZTSRegion == "")

	// Make sure profile is correct
	assert.True(t, opts.Profile == "zts-profile")
	assert.True(t, opts.ProfileRestrictTo == "zts:RestrictTo")

	// Make sure services are set
	assert.True(t, len(opts.Services) == 3)
	assert.True(t, opts.Domain == "athenz")
	assert.True(t, opts.Name == "athenz.api")

	// Zeroth service should be the one from "service" key, the remaining are from "services" in no particular order
	assert.True(t, assertService(opts.Services[0], sc.Service{Name: "api", User: "nobody", Uid: getUid("nobody"), Gid: getUserGid("nobody"), FileMode: 288, Threshold: sc.DefaultThreshold}))
	assert.True(t, assertInServices(opts.Services[1:], sc.Service{Name: "ui", User: "root", Uid: 0, Gid: 0, FileMode: 288, Threshold: sc.DefaultThreshold}))
	assert.True(t, assertInServices(opts.Services[1:], sc.Service{Name: "yamas", User: "nobody", Uid: getUid("nobody"), Group: "sys", Gid: getGid(t, "sys"), Threshold: sc.DefaultThreshold}))

	assert.Equal(t, sc.DefaultThreshold, opts.SshThreshold)
	assert.Equal(t, sc.DefaultThreshold, opts.Threshold)
}

func TestOptionsWithRoleThreshold(t *testing.T) {
	_, profileConfig, _ := getAccessProfileConfig("data/profile_config", "http://localhost:80")
	cfg, cfgAccount, _ := getConfig("data/sia_config_threshold_role", "-service", "http://localhost:80", false, "us-west-2")
	opts, e := setOptions(cfg, cfgAccount, profileConfig, "/tmp", "1.0.0")
	require.Nilf(t, e, "error should be empty, error: %v", e)
	require.NotNil(t, opts, "should be able to get Options")
	assert.Equal(t, 1440, opts.RefreshInterval)
	assert.Empty(t, opts.ZTSRegion)
	assert.Equal(t, 5, opts.FailCountForExit)
	assert.Equal(t, 2, *opts.StoreTokenOption)

	// Make sure profile is correct
	assert.Equal(t, "zts-profile", opts.Profile)

	// Make sure services are set
	assert.Equal(t, 3, len(opts.Services))
	assert.Equal(t, "athenz", opts.Domain)
	assert.Equal(t, "athenz.api", opts.Name)

	// Zeroth service should be the one from "service" key, the remaining are from "services" in no particular order
	assert.True(t, assertService(opts.Services[0], sc.Service{Name: "api", User: "nobody", Uid: getUid("nobody"), Gid: getUserGid("nobody"), FileMode: 288, Threshold: 20}))
	assert.True(t, assertInServices(opts.Services[1:], sc.Service{Name: "ui", User: "root", Uid: 0, Gid: 0, FileMode: 288, Threshold: 20}))
	assert.True(t, assertInServices(opts.Services[1:], sc.Service{Name: "yamas", User: "nobody", Uid: getUid("nobody"), Group: "sys", Gid: getGid(t, "sys"), Threshold: 20}))
	assert.Equal(t, float64(25), opts.Roles[0].Threshold)

	assert.Equal(t, sc.DefaultThreshold, opts.SshThreshold)
	assert.Equal(t, float64(20), opts.Threshold)
}

func TestOptionsWithServiceAccountThreshold(t *testing.T) {
	_, profileConfig, _ := getAccessProfileConfig("data/profile_config", "http://localhost:80")
	cfg, cfgAccount, _ := getConfig("data/sia_config_threshold_service", "-service", "http://localhost:80", false, "us-west-2")
	opts, e := setOptions(cfg, cfgAccount, profileConfig, "/tmp", "1.0.0")
	require.Nilf(t, e, "error should be empty, error: %v", e)
	require.NotNil(t, opts, "should be able to get Options")
	assert.True(t, opts.RefreshInterval == 1440)
	assert.True(t, opts.ZTSRegion == "")

	// Make sure profile is correct
	assert.True(t, opts.Profile == "zts-profile")

	// Make sure services are set
	assert.True(t, len(opts.Services) == 3)
	assert.True(t, opts.Domain == "athenz")
	assert.True(t, opts.Name == "athenz.api")

	// Zeroth service should be the one from "service" key, the remaining are from "services" in no particular order
	assert.True(t, assertService(opts.Services[0], sc.Service{Name: "api", User: "nobody", Uid: getUid("nobody"), Gid: getUserGid("nobody"), FileMode: 288, Threshold: 35}))
	assert.True(t, assertInServices(opts.Services[1:], sc.Service{Name: "ui", User: "root", Uid: 0, Gid: 0, FileMode: 288, Threshold: 35}))
	assert.True(t, assertInServices(opts.Services[1:], sc.Service{Name: "yamas", User: "nobody", Uid: getUid("nobody"), Group: "sys", Gid: getGid(t, "sys"), Threshold: 25}))

	assert.Equal(t, float64(60), opts.SshThreshold)
	assert.Equal(t, float64(35), opts.Threshold)
}

// TestOptionsWithConfig test the scenario when /etc/sia/sia_config is present
func TestOptionsWithConfig(t *testing.T) {
	cfg, cfgAccount, _ := getConfig("data/sia_config", "-service", "http://localhost:80", false, "us-west-2")
	assert.Equal(t, "", cfg.SiaKeyDir)
	assert.Equal(t, "", cfg.SiaCertDir)
	assert.Equal(t, "", cfg.SiaTokenDir)
	assert.Equal(t, "", cfg.SiaBackupDir)

	opts, e := setOptions(cfg, cfgAccount, nil, "/var/lib/sia", "1.0.0")
	require.Nilf(t, e, "error should be empty, error: %v", e)
	require.NotNil(t, opts, "should be able to get Options")
	assert.Equal(t, 1440, opts.RefreshInterval)
	assert.Equal(t, "", opts.ZTSRegion)
	assert.Equal(t, "/var/lib/sia/keys", opts.KeyDir)
	assert.Equal(t, "/var/lib/sia/certs", opts.CertDir)
	assert.Equal(t, "/var/lib/sia/tokens", opts.TokenDir)
	assert.Equal(t, "/var/lib/sia/backup", opts.BackupDir)
	assert.Equal(t, "host1.athenz.io,host2.athenz.io", opts.SshPrincipals)

	assert.Equal(t, 2, len(opts.AddlSanDNSEntries))
	assert.Equal(t, "svc1.athenz.io", opts.AddlSanDNSEntries[0])
	assert.Equal(t, "svc2.athenz.io", opts.AddlSanDNSEntries[1])

	assert.Equal(t, []string{"athenz.api@athenz.io", "admin@athenz.io"}, opts.EmailAddresses)

	// Make sure services are set
	assert.Equal(t, 3, len(opts.Services))
	assert.Equal(t, "athenz", opts.Domain)
	assert.Equal(t, "athenz.api", opts.Name)

	// Zeroth service should be the one from "service" key, the remaining are from "services" in no particular order
	assert.True(t, assertService(opts.Services[0], sc.Service{Name: "api", User: "nobody", Uid: getUid("nobody"), Gid: getUserGid("nobody"), FileMode: 288, Threshold: sc.DefaultThreshold}))
	assert.True(t, assertInServices(opts.Services[1:], sc.Service{Name: "ui", User: "root", Uid: 0, Gid: 0, FileMode: 288, Threshold: sc.DefaultThreshold}))
	assert.True(t, assertInServices(opts.Services[1:], sc.Service{Name: "yamas", User: "nobody", Uid: getUid("nobody"), Group: "sys", Gid: getGid(t, "sys"), Threshold: sc.DefaultThreshold}))

	assert.Equal(t, sc.DefaultThreshold, opts.Threshold)
	assert.Equal(t, sc.DefaultThreshold, opts.SshThreshold)

	assert.Equal(t, "/var/lib/sia/keys/athenz.api.key.pem", opts.OTel.ClientKeyPath)
	assert.Equal(t, "/var/lib/sia/certs/athenz.api.cert.pem", opts.OTel.ClientCertPath)
	assert.Equal(t, true, opts.OTel.MTLS)
	assert.Equal(t, "some_id", opts.OTel.ServiceInstanceID)
	assert.Equal(t, "otel-collector.svc.cluster.local:4318", opts.OTel.CollectorEndpoint)
}

// TestOptionsNoService test the scenario when /etc/sia/sia_config is present, but service is not repeated in services
func TestOptionsNoService(t *testing.T) {
	cfg, cfgAccount, e := getConfig("data/sia_no_service", "-service", "http://localhost:80", false, "us-west-2")
	require.NotNilf(t, e, "error should be thrown, error: %v", e)

	cfg, cfgAccount, _ = getConfig("data/sia_no_service2", "-service", "http://localhost:80", false, "us-west-2")
	_, e = setOptions(cfg, cfgAccount, nil, "/tmp", "1.0.0")
	require.NotNilf(t, e, "error should be thrown, error: %v", e)
}

// TestOptionsNoServices test the scenario when only "service" is mentioned and there are no multiple "services"
func TestOptionsNoServices(t *testing.T) {
	cfg, cfgAccount, _ := getConfig("data/sia_no_services", "-service", "http://localhost:80", false, "us-west-2")
	opts, e := setOptions(cfg, cfgAccount, nil, "/tmp", "1.0.0")
	require.Nilf(t, e, "error should not be thrown, error: %v", e)
	assert.Equal(t, 120, opts.RefreshInterval)
	assert.Equal(t, "us-west-2", opts.ZTSRegion)
	assert.Equal(t, "athenz.io", opts.SpiffeTrustDomain)

	// Make sure one service is set
	assert.Equal(t, 1, len(opts.Services))
	assert.Equal(t, "athenz", opts.Domain)
	assert.Equal(t, "athenz.api", opts.Name)
	assert.True(t, assertService(opts.Services[0], sc.Service{Name: "api", User: "nobody", Uid: getUid("nobody"), Gid: getUserGid("nobody"), FileMode: 288, Threshold: sc.DefaultThreshold}))
	assert.True(t, opts.FileDirectUpdate)
}

func TestOptionsWithGenerateRoleKeyConfig(t *testing.T) {
	cfg, cfgAccount, _ := getConfig("data/sia_generate_role_key", "-service", "http://localhost:80", false, "us-west-2")
	opts, e := setOptions(cfg, cfgAccount, nil, "/tmp", "1.0.0")
	require.Nilf(t, e, "error should not be thrown, error: %v", e)
	assert.True(t, opts.GenerateRoleKey)
	assert.Equal(t, 2, len(opts.Roles))
	count := 0
	for _, role := range opts.Roles {
		switch role.Name {
		case "sports:role.readers":
			assert.Equal(t, 0440, role.FileMode)
			assert.Equal(t, "/tmp/keys/sports:role.readers.key.pem", role.RoleKeyFilename)
			count += 1
		case "sports:role.writers":
			assert.Equal(t, 0440, role.FileMode)
			assert.Equal(t, "/tmp/keys/sports:role.writers.key.pem", role.RoleKeyFilename)
			count += 1
		}
	}
	assert.Equal(t, 2, count)
}

func TestOptionsWithRoles(t *testing.T) {
	cfg, cfgAccount, _ := getConfig("data/sia_with_roles", "-service", "http://localhost:80", false, "us-west-2")
	opts, e := setOptions(cfg, cfgAccount, nil, "/tmp", "1.0.0")
	require.Nilf(t, e, "error should not be thrown, error: %v", e)
	assert.False(t, opts.GenerateRoleKey)
	assert.Equal(t, 2, len(opts.Roles))
	count := 0
	for _, role := range opts.Roles {
		switch role.Name {
		case "sports:role.readers":
			assert.Equal(t, 0440, role.FileMode)
			assert.Equal(t, "", role.RoleKeyFilename)
			assert.Equal(t, "/tmp/certs/sports:role.readers.cert.pem", role.RoleCertFilename)
			assert.Equal(t, "/tmp/keys/athenz.api.key.pem", role.SvcKeyFilename)
			assert.Equal(t, "/tmp/certs/athenz.api.cert.pem", role.SvcCertFilename)
			count += 1
		case "sports:role.writers":
			assert.Equal(t, 0440, role.FileMode)
			assert.Equal(t, "", role.RoleKeyFilename)
			assert.Equal(t, "/tmp/certs/sports:role.writers.cert.pem", role.RoleCertFilename)
			assert.Equal(t, "/tmp/keys/athenz.api.key.pem", role.SvcKeyFilename)
			assert.Equal(t, "/tmp/certs/athenz.api.cert.pem", role.SvcCertFilename)
			count += 1
		}
	}
	assert.Equal(t, 2, count)
}

func TestOptionsWithRotateKeyConfig(t *testing.T) {
	cfg, cfgAccount, _ := getConfig("data/sia_rotate_key", "-service", "http://localhost:80", false, "us-west-2")
	opts, e := setOptions(cfg, cfgAccount, nil, "/tmp", "1.0.0")
	require.Nilf(t, e, "error should not be thrown, error: %v", e)
	assert.True(t, opts.RotateKey)
}

func TestGetRunsAsUidGid(t *testing.T) {

	tests := map[string]struct {
		filename       string
		uid            int
		gid            int
		dropPrivileges bool
	}{
		"single-user-with-roles1": {
			filename:       "data/sia_config_same_user_with_roles",
			uid:            getUid("nobody"),
			gid:            getUserGid("nobody"),
			dropPrivileges: true,
		},
		"multiple-users": {
			filename:       "data/sia_config",
			uid:            -1,
			gid:            -1,
			dropPrivileges: true,
		},
		"multiple-users-with-roles": {
			filename:       "data/sia_config_with_roles",
			uid:            -1,
			gid:            -1,
			dropPrivileges: true,
		},
		"single-user": {
			filename:       "data/sia_config_same_user",
			uid:            getUid("nobody"),
			gid:            getUserGid("nobody"),
			dropPrivileges: true,
		},
		"single-user-with-roles": {
			filename:       "data/sia_config_same_user_with_roles",
			uid:            getUid("nobody"),
			gid:            getUserGid("nobody"),
			dropPrivileges: true,
		},
		"single-user-keep": {
			filename:       "data/sia_config_same_user",
			uid:            -1,
			gid:            -1,
			dropPrivileges: false,
		},
		"single-user-role-mismatch": {
			filename:       "data/sia_config_same_user_role_mismatch",
			uid:            -1,
			gid:            -1,
			dropPrivileges: true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			cfg, cfgAccount, _ := getConfig(tt.filename, "-service", "http://localhost:80", false, "us-west-2")
			cfg.DropPrivileges = tt.dropPrivileges
			opts, _ := setOptions(cfg, cfgAccount, nil, "/tmp", "1.0.0")
			uid, gid := GetRunsAsUidGid(opts)
			assert.True(t, uid == tt.uid)
			assert.True(t, gid == tt.gid)
		})
	}
}

func toServiceNames(services []sc.Service) []string {
	var serviceNames []string

	for _, srv := range services {
		serviceNames = append(serviceNames, srv.Name)
	}

	return serviceNames
}

func TestOptionsWithAccessToken(t *testing.T) {
	a := assert.New(t)

	cfg, configAccount, _ := getConfig("data/sia_config.with-access-tokens", "-service", "http://localhost:80", false, "us-west-2")
	cfg.DropPrivileges = false
	siaDir := "/tmp"
	opts, err := setOptions(cfg, configAccount, nil, siaDir, "1.0.0")
	require.Nilf(t, err, "error should not be thrown, error: %v", err)

	a.Equal(opts.TokenDir, filepath.Join(siaDir, "tokens"))
	a.Equal(cfg.Service, "api")
	serviceNames := toServiceNames(opts.Services)
	a.Contains(serviceNames, "api")
	a.Contains(serviceNames, "splunk")
	a.Contains(serviceNames, "logger")

	a.True(assertToken(opts.AccessTokens, config.AccessToken{
		FileName:                 "reader",
		Service:                  "api",
		Domain:                   "athenz.demo",
		Roles:                    []string{"reader"},
		Expiry:                   sc.DefaultTokenExpiry,
		User:                     "nobody",
		ProxyPrincipalSpiffeUris: "",
	}))

	a.True(assertToken(opts.AccessTokens, config.AccessToken{
		FileName:                 "poweruser",
		Service:                  "api",
		Domain:                   "athenz.demo",
		Roles:                    []string{"reader-admin"},
		Expiry:                   10800,
		User:                     "nobody",
		ProxyPrincipalSpiffeUris: "",
	}))

	a.True(assertToken(opts.AccessTokens, config.AccessToken{
		FileName:                 "consumer",
		Service:                  "api",
		Domain:                   "athenz.demo",
		Roles:                    []string{"reader", "reader-admin"},
		Expiry:                   sc.DefaultTokenExpiry,
		User:                     "nobody",
		ProxyPrincipalSpiffeUris: "",
	}))

	a.True(assertToken(opts.AccessTokens, config.AccessToken{
		FileName:                 "writer",
		Service:                  "api",
		Domain:                   "athenz.demo",
		Roles:                    []string{"writer", "writer-admin"},
		Expiry:                   10800,
		User:                     "nobody",
		ProxyPrincipalSpiffeUris: "",
	}))

	a.True(assertToken(opts.AccessTokens, config.AccessToken{
		FileName:                 "splunk",
		Service:                  "logger",
		Domain:                   "athenz.demo",
		Roles:                    []string{"splunk"},
		Expiry:                   sc.DefaultTokenExpiry,
		User:                     "nobody",
		ProxyPrincipalSpiffeUris: "",
	}))

	a.True(assertToken(opts.AccessTokens, config.AccessToken{
		FileName:                 "all",
		Service:                  "api",
		Domain:                   "athenz.demo",
		Roles:                    []string{"*"},
		Expiry:                   sc.DefaultTokenExpiry,
		User:                     "nobody",
		ProxyPrincipalSpiffeUris: "",
	}))

	a.True(assertToken(opts.AccessTokens, config.AccessToken{
		FileName:                 "spiffe",
		Service:                  "api",
		Domain:                   "athenz.demo",
		Roles:                    []string{"writer", "writer-admin"},
		Expiry:                   10800,
		User:                     "nobody",
		ProxyPrincipalSpiffeUris: "spiffe://athenz/sa/api,spiffe://athenz/sa/logger",
	}))

	log.Print(opts)
}

func TestInvalidAccessTokenRole(t *testing.T) {
	cfg, configAccount, _ := getConfig("data/sia_config.invalid-role-access-token", "-service", "http://localhost:80", false, "us-west-2")
	siaDir := "/tmp"
	opts, err := setOptions(cfg, configAccount, nil, siaDir, "1.0.0")
	require.NotNilf(t, err, "error should be thrown, error: %v", err)
	require.Nil(t, opts)
}

func TestInvalidAccessTokenDomain(t *testing.T) {
	cfg, configAccount, _ := getConfig("data/sia_config.invalid-domain-access-token", "-service", "http://localhost:80", false, "us-west-2")
	siaDir := "/tmp"
	opts, err := setOptions(cfg, configAccount, nil, siaDir, "1.0.0")
	require.NotNilf(t, err, "error should be thrown, error: %v", err)
	require.Nil(t, opts)
}

func TestGetRoleServiceOwner(t *testing.T) {
	services := []sc.Service{
		{
			Name: "svc1",
		},
		{
			Name: "svc2",
		},
	}
	svc := getRoleServiceOwner("", services)
	assert.True(t, svc.Name == "svc1")

	svc = getRoleServiceOwner("svc1", services)
	assert.True(t, svc.Name == "svc1")

	svc = getRoleServiceOwner("svc2", services)
	assert.True(t, svc.Name == "svc2")

	svc = getRoleServiceOwner("svc3", services)
	assert.True(t, svc.Name == "svc1")
}

func assertToken(tokens []config.AccessToken, token config.AccessToken) bool {
	log.Printf("Looking for Token: %+v", token)
	for _, t := range tokens {
		log.Printf("Token: %+v", t)
		if t.FileName == token.FileName &&
			t.Service == token.Service &&
			t.Domain == token.Domain &&
			reflect.DeepEqual(t.Roles, token.Roles) &&
			t.Expiry == token.Expiry &&
			t.User == token.User &&
			t.ProxyPrincipalSpiffeUris == token.ProxyPrincipalSpiffeUris {
			return true
		}
	}
	return false
}

func idCommandId(arg string) int {
	out, err := exec.Command(util.GetUtilPath("id"), arg).Output()
	if err != nil {
		log.Fatalf("Cannot exec 'id %s': %v\n", arg, err)
	}
	s := strings.Trim(string(out), "\n\r ")
	id, err := strconv.Atoi(s)
	if err != nil {
		log.Fatalf("Unexpected UID/GID format in user record: %s\n", string(out))
	}
	return id
}

func TestInitEnvConfigAwsProvider(t *testing.T) {
	os.Setenv("ATHENZ_SIA_SANDNS_WILDCARD", "true")
	os.Setenv("ATHENZ_SIA_SANDNS_HOSTNAME", "true")
	os.Setenv("ATHENZ_SIA_HOSTNAME_SUFFIX", "zts.athenz.cloud")
	os.Setenv("ATHENZ_SIA_REGIONAL_STS", "true")
	os.Setenv("ATHENZ_SIA_GENERATE_ROLE_KEY", "true")
	os.Setenv("ATHENZ_SIA_ROTATE_KEY", "false")
	os.Setenv("ATHENZ_SIA_USER", "root")
	os.Setenv("ATHENZ_SIA_GROUP", "nobody")
	os.Setenv("ATHENZ_SIA_SDS_UDS_PATH", "/tmp/uds")
	os.Setenv("ATHENZ_SIA_SDS_UDS_UID", "1336")
	os.Setenv("ATHENZ_SIA_EXPIRY_TIME", "10001")
	os.Setenv("ATHENZ_SIA_REFRESH_INTERVAL", "120")
	os.Setenv("ATHENZ_SIA_ZTS_REGION", "us-west-3")
	os.Setenv("ATHENZ_SIA_DROP_PRIVILEGES", "true")
	os.Setenv("ATHENZ_SIA_FILE_DIRECT_UPDATE", "true")
	os.Setenv("ATHENZ_SIA_IAM_ROLE_ARN", "arn:aws:iam::123456789012:role/athenz.api")
	os.Setenv("ATHENZ_SIA_ACCOUNT_ROLES", "{\"sports:role.readers\":{\"service\":\"api\"},\"sports:role.writers\":{\"user\": \"nobody\"}}")
	os.Setenv("ATHENZ_SIA_ACCESS_TOKENS", "{\"sports/api\":{\"roles\":[\"sports:role.readers\"],\"expires_in\":3600}}")
	os.Setenv("ATHENZ_SIA_KEY_DIR", "/var/athenz/keys")
	os.Setenv("ATHENZ_SIA_CERT_DIR", "/var/athenz/certs")
	os.Setenv("ATHENZ_SIA_TOKEN_DIR", "/var/athenz/tokens")
	os.Setenv("ATHENZ_SIA_SSH_PRINCIPALS", "host1.athenz.io")
	os.Setenv("ATHENZ_SIA_FAIL_COUNT_FOR_EXIT", "10")
	os.Setenv("ATHENZ_SIA_SPIFFE_TRUST_DOMAIN", "athenz.io")
	os.Setenv("ATHENZ_SIA_STORE_TOKEN_OPTION", "2")
	os.Setenv("ATHENZ_SIA_OMIT_DOMAIN", "true")
	os.Setenv("ATHENZ_SIA_SANDNS_X509_CNAMES", "svc1.athenz.io,svc2.athenz.io")
	os.Setenv("ATHENZ_SIA_SAN_EMAIL_ADDRESSES", "athenz.api@athenz.io,admin@athenz.io")
	os.Setenv("ATHENZ_SIA_RUN_AFTER", "/run-after.sh")
	os.Setenv("ATHENZ_SIA_RUN_AFTER_CERTS_ERROR", "/run-after-error.sh")
	os.Setenv("ATHENZ_SIA_RUN_AFTER_TOKENS", "/run-after-tokens.sh")
	os.Setenv("ATHENZ_SIA_RUN_AFTER_TOKENS_ERROR", "/run-after-tokens-error.sh")
	os.Setenv("OTEL_COLLECTOR_ENDPOINT", "otel-collector.svc.cluster.local:4318")
	os.Setenv("OTEL_MTLS", "true")
	os.Setenv("OTEL_SERVICE_INSTANCE_ID", "some_id")

	provider := MockAWSProvider{
		Name:     fmt.Sprintf("athenz.aws.us-west-2"),
		Hostname: "",
	}
	cfg, cfgAccount, err := InitEnvConfig(nil, provider)
	require.Nilf(t, err, "error should be empty, error: %v", err)
	assert.True(t, cfg.SanDnsWildcard)
	assert.True(t, cfg.SanDnsHostname)
	assert.True(t, cfg.UseRegionalSTS)
	assert.True(t, cfg.GenerateRoleKey)
	assert.True(t, cfg.FileDirectUpdate)
	assert.False(t, cfg.RotateKey)
	assert.Equal(t, "root", cfg.User)
	assert.Equal(t, "nobody", cfg.Group)
	assert.Equal(t, "/tmp/uds", cfg.SDSUdsPath)
	assert.Equal(t, 1336, cfg.SDSUdsUid)
	assert.Equal(t, 10001, cfg.ExpiryTime)
	assert.Equal(t, 120, cfg.RefreshInterval)
	assert.Equal(t, "us-west-3", cfg.ZTSRegion)
	assert.True(t, cfg.DropPrivileges)
	assert.Equal(t, "/var/athenz/keys", cfg.SiaKeyDir)
	assert.Equal(t, "/var/athenz/certs", cfg.SiaCertDir)
	assert.Equal(t, "/var/athenz/tokens", cfg.SiaTokenDir)
	assert.Equal(t, "zts.athenz.cloud", cfg.HostnameSuffix)
	assert.Equal(t, "athenz.io", cfg.SpiffeTrustDomain)
	assert.Equal(t, "svc1.athenz.io,svc2.athenz.io", cfg.SanDnsX509Cnames)
	assert.Equal(t, "athenz.api@athenz.io,admin@athenz.io", cfg.SanEmailAddresses)

	assert.Equal(t, 1, len(cfg.AccessTokens))
	assert.Equal(t, cfg.AccessTokens["sports/api"].Service, "")
	assert.Equal(t, 1, len(cfg.AccessTokens["sports/api"].Roles))
	assert.Equal(t, "sports:role.readers", cfg.AccessTokens["sports/api"].Roles[0])
	assert.Equal(t, 3600, cfg.AccessTokens["sports/api"].Expiry)

	assert.Equal(t, "123456789012", cfgAccount.Account)
	assert.Equal(t, "athenz", cfgAccount.Domain)
	assert.Equal(t, "api", cfgAccount.Service)
	assert.Equal(t, "athenz.api", cfgAccount.Name)
	assert.Equal(t, 2, len(cfgAccount.Roles))
	assert.Equal(t, "host1.athenz.io", cfg.SshPrincipals)
	assert.Equal(t, 10, cfg.FailCountForExit)
	assert.Equal(t, 2, *cfg.StoreTokenOption)
	assert.True(t, cfgAccount.OmitDomain)
	assert.Equal(t, "/run-after.sh", cfg.RunAfterCerts)
	assert.Equal(t, "/run-after-error.sh", cfg.RunAfterCertsErr)
	assert.Equal(t, "/run-after-tokens.sh", cfg.RunAfterTokens)
	assert.Equal(t, "/run-after-tokens-error.sh", cfg.RunAfterTokensErr)

	assert.Equal(t, true, cfg.OTel.MTLS)
	assert.Equal(t, "some_id", cfg.OTel.ServiceInstanceID)
	assert.Equal(t, "otel-collector.svc.cluster.local:4318", cfg.OTel.CollectorEndpoint)

	os.Clearenv()
}

func TestInitEnvConfigGcpProvider(t *testing.T) {
	os.Setenv("ATHENZ_SIA_SANDNS_WILDCARD", "true")
	os.Setenv("ATHENZ_SIA_SANDNS_HOSTNAME", "true")
	os.Setenv("ATHENZ_SIA_HOSTNAME_SUFFIX", "zts.athenz.cloud")
	os.Setenv("ATHENZ_SIA_REGIONAL_STS", "true")
	os.Setenv("ATHENZ_SIA_GENERATE_ROLE_KEY", "true")
	os.Setenv("ATHENZ_SIA_ROTATE_KEY", "false")
	os.Setenv("ATHENZ_SIA_USER", "root")
	os.Setenv("ATHENZ_SIA_GROUP", "nobody")
	os.Setenv("ATHENZ_SIA_SDS_UDS_PATH", "/tmp/uds")
	os.Setenv("ATHENZ_SIA_SDS_UDS_UID", "1336")
	os.Setenv("ATHENZ_SIA_EXPIRY_TIME", "10001")
	os.Setenv("ATHENZ_SIA_REFRESH_INTERVAL", "120")
	os.Setenv("ATHENZ_SIA_ZTS_REGION", "us-west-3")
	os.Setenv("ATHENZ_SIA_DROP_PRIVILEGES", "true")
	os.Setenv("ATHENZ_SIA_FILE_DIRECT_UPDATE", "true")
	os.Setenv("ATHENZ_SIA_ACCOUNT_ROLES", "{\"sports:role.readers\":{\"service\":\"api\"},\"sports:role.writers\":{\"user\": \"nobody\"}}")
	os.Setenv("ATHENZ_SIA_ACCESS_TOKENS", "{\"sports/api\":{\"roles\":[\"sports:role.readers\"],\"expires_in\":3600}}")
	os.Setenv("ATHENZ_SIA_KEY_DIR", "/var/athenz/keys")
	os.Setenv("ATHENZ_SIA_CERT_DIR", "/var/athenz/certs")
	os.Setenv("ATHENZ_SIA_TOKEN_DIR", "/var/athenz/tokens")
	os.Setenv("ATHENZ_SIA_SSH_PRINCIPALS", "host1.athenz.io")
	os.Setenv("ATHENZ_SIA_FAIL_COUNT_FOR_EXIT", "10")
	os.Setenv("ATHENZ_SIA_SPIFFE_TRUST_DOMAIN", "athenz.io")
	os.Setenv("ATHENZ_SIA_STORE_TOKEN_OPTION", "2")
	os.Setenv("ATHENZ_SIA_OMIT_DOMAIN", "true")
	os.Setenv("ATHENZ_SIA_SANDNS_X509_CNAMES", "svc1.athenz.io,svc2.athenz.io")
	os.Setenv("ATHENZ_SIA_SAN_EMAIL_ADDRESSES", "athenz.api@athenz.io,admin@athenz.io")
	os.Setenv("ATHENZ_SIA_DOMAIN_NAME", "athenz")
	os.Setenv("ATHENZ_SIA_SERVICE_NAME", "api")
	os.Setenv("OTEL_COLLECTOR_ENDPOINT", "otel-collector.svc.cluster.local:4318")
	os.Setenv("OTEL_MTLS", "true")
	os.Setenv("OTEL_SERVICE_INSTANCE_ID", "some_id")

	provider := MockGCPProvider{
		Name:     fmt.Sprintf("athenz.gcp.us-west-2"),
		Hostname: "",
	}
	cfg, cfgAccount, err := InitEnvConfig(nil, provider)
	require.Nilf(t, err, "error should be empty, error: %v", err)
	require.Nilf(t, cfgAccount, "cfgAccount should be nil")
	assert.True(t, cfg.SanDnsWildcard)
	assert.True(t, cfg.SanDnsHostname)
	assert.True(t, cfg.UseRegionalSTS)
	assert.True(t, cfg.GenerateRoleKey)
	assert.True(t, cfg.FileDirectUpdate)
	assert.False(t, cfg.RotateKey)
	assert.Equal(t, "root", cfg.User)
	assert.Equal(t, "nobody", cfg.Group)
	assert.Equal(t, "/tmp/uds", cfg.SDSUdsPath)
	assert.Equal(t, 1336, cfg.SDSUdsUid)
	assert.Equal(t, 10001, cfg.ExpiryTime)
	assert.Equal(t, 120, cfg.RefreshInterval)
	assert.Equal(t, "us-west-3", cfg.ZTSRegion)
	assert.True(t, cfg.DropPrivileges)
	assert.Equal(t, "/var/athenz/keys", cfg.SiaKeyDir)
	assert.Equal(t, "/var/athenz/certs", cfg.SiaCertDir)
	assert.Equal(t, "/var/athenz/tokens", cfg.SiaTokenDir)
	assert.Equal(t, "zts.athenz.cloud", cfg.HostnameSuffix)
	assert.Equal(t, "athenz.io", cfg.SpiffeTrustDomain)
	assert.Equal(t, "svc1.athenz.io,svc2.athenz.io", cfg.SanDnsX509Cnames)
	assert.Equal(t, "athenz.api@athenz.io,admin@athenz.io", cfg.SanEmailAddresses)

	assert.Equal(t, 1, len(cfg.AccessTokens))
	assert.Equal(t, cfg.AccessTokens["sports/api"].Service, "")
	assert.Equal(t, 1, len(cfg.AccessTokens["sports/api"].Roles))
	assert.Equal(t, "sports:role.readers", cfg.AccessTokens["sports/api"].Roles[0])
	assert.Equal(t, 3600, cfg.AccessTokens["sports/api"].Expiry)

	assert.Equal(t, "athenz", cfg.Domain)
	assert.Equal(t, "api", cfg.Service)
	assert.Equal(t, 2, len(cfg.Roles))
	assert.Equal(t, "host1.athenz.io", cfg.SshPrincipals)
	assert.Equal(t, 10, cfg.FailCountForExit)
	assert.Equal(t, 2, *cfg.StoreTokenOption)

	assert.Equal(t, true, cfg.OTel.MTLS)
	assert.Equal(t, "some_id", cfg.OTel.ServiceInstanceID)
	assert.Equal(t, "otel-collector.svc.cluster.local:4318", cfg.OTel.CollectorEndpoint)

	os.Clearenv()
}

func TestInitGenericProfileConfigNoConfig(t *testing.T) {

	provider := MockGCPProvider{
		Name:     "athenz.gcp.us-west-2",
		Hostname: "",
	}
	cfg, profileConfig, err := InitGenericProfileConfig(nil, "http://127.0.0.1:5082", "", "", provider)
	require.Nilf(t, err, "error should be empty, error: %v", err)
	require.NotNil(t, cfg, "config object should be generated")
	require.NotNil(t, profileConfig, "access profile config object should be generated")

	assert.Equal(t, "mockGCPProject", cfg.Account)
	assert.Equal(t, "mockAthenzDomain", cfg.Domain)
	assert.Equal(t, "mockAthenzService", cfg.Service)
	assert.Equal(t, "testProf", profileConfig.Profile)
	assert.Equal(t, "", profileConfig.ProfileRestrictTo)
}

func TestInitGenericProfileConfigWithConfig(t *testing.T) {

	provider := MockGCPProvider{
		Name:     "athenz.gcp.us-west-2",
		Hostname: "",
	}
	// the settings from the given config object must be carried over
	// while the account, domain and service values are always updated
	// based on the values retrieved from the metadata service
	config := &sc.Config{
		Account:           "gcpProject",
		Domain:            "sports",
		Service:           "api",
		User:              "nobody",
		SanEmailAddresses: "athenz.api@athenz.io",
		SanDnsWildcard:    true,
		ExpiryTime:        240,
		SiaKeyDir:         "/var/athenz/keys",
		Roles: map[string]sc.ConfigRole{
			"sports:role.readers": {Service: "api"},
		},
	}
	cfg, profileConfig, err := InitGenericProfileConfig(config, "http://127.0.0.1:5082", "", "", provider)
	require.Nilf(t, err, "error should be empty, error: %v", err)
	require.NotNil(t, profileConfig, "access profile config object should be generated")
	assert.Same(t, config, cfg, "the given config object should be updated in place")

	assert.Equal(t, "mockGCPProject", cfg.Account)
	assert.Equal(t, "mockAthenzDomain", cfg.Domain)
	assert.Equal(t, "mockAthenzService", cfg.Service)
	assert.Equal(t, "testProf", profileConfig.Profile)

	assert.Equal(t, "nobody", cfg.User)
	assert.Equal(t, "athenz.api@athenz.io", cfg.SanEmailAddresses)
	assert.True(t, cfg.SanDnsWildcard)
	assert.Equal(t, 240, cfg.ExpiryTime)
	assert.Equal(t, "/var/athenz/keys", cfg.SiaKeyDir)
	assert.Equal(t, 1, len(cfg.Roles))
}

func TestInitGenericProfileConfigNoAccessProfile(t *testing.T) {

	provider := MockGCPProvider{
		Name:           "athenz.gcp.us-west-2",
		Hostname:       "",
		ProfileFailure: true,
	}
	// access profile failures are ignored, so we still expect our
	// config object to be updated with the metadata values
	config := &sc.Config{
		User:              "nobody",
		SanEmailAddresses: "athenz.api@athenz.io",
	}
	cfg, profileConfig, err := InitGenericProfileConfig(config, "http://127.0.0.1:5082", "", "", provider)
	require.Nilf(t, err, "error should be empty, error: %v", err)
	require.Nil(t, profileConfig, "access profile config object should not be generated")
	assert.Same(t, config, cfg, "the given config object should be updated in place")

	assert.Equal(t, "mockGCPProject", cfg.Account)
	assert.Equal(t, "mockAthenzDomain", cfg.Domain)
	assert.Equal(t, "mockAthenzService", cfg.Service)
	assert.Equal(t, "nobody", cfg.User)
	assert.Equal(t, "athenz.api@athenz.io", cfg.SanEmailAddresses)
}

func TestInitGenericProfileConfigMetaFailure(t *testing.T) {

	provider := MockGCPProvider{
		Name:        "athenz.gcp.us-west-2",
		Hostname:    "",
		MetaFailure: true,
	}
	// if we're unable to retrieve our details from the metadata service
	// then the given config object must be returned unmodified
	config := &sc.Config{
		Domain: "sports",
		User:   "nobody",
	}
	cfg, profileConfig, err := InitGenericProfileConfig(config, "http://127.0.0.1:5082", "", "", provider)
	require.NotNil(t, err, "error should be returned")
	require.Nil(t, profileConfig, "access profile config object should not be generated")
	assert.Same(t, config, cfg, "the given config object should be returned")

	assert.Equal(t, "", cfg.Account)
	assert.Equal(t, "sports", cfg.Domain)
	assert.Equal(t, "", cfg.Service)
	assert.Equal(t, "nobody", cfg.User)

	// without a config object we expect a nil config object back

	cfg, profileConfig, err = InitGenericProfileConfig(nil, "http://127.0.0.1:5082", "", "", provider)
	require.NotNil(t, err, "error should be returned")
	require.Nil(t, cfg, "config object should not be generated")
	require.Nil(t, profileConfig, "access profile config object should not be generated")
}

func TestGetConfigWithSshHostKeyType(t *testing.T) {

	tests := map[string]struct {
		filename    string
		parseFailed bool
		hostKeyType hostkey.KeyType
	}{
		"config-with-no-keytype": {
			filename:    "data/sia_config",
			parseFailed: false,
			hostKeyType: 0,
		},
		"config-with-rsa": {
			filename:    "data/sia_config_ssh_rsa",
			parseFailed: false,
			hostKeyType: hostkey.Rsa,
		},
		"config-with-ecdsa": {
			filename:    "data/sia_config_ssh_ecdsa",
			parseFailed: false,
			hostKeyType: hostkey.Ecdsa,
		},
		"config-with-ed25519": {
			filename:    "data/sia_config_ssh_ed25519",
			parseFailed: false,
			hostKeyType: hostkey.Ed25519,
		},
		"config-with-unknown": {
			filename:    "data/sia_config_ssh_unknown",
			parseFailed: true,
			hostKeyType: hostkey.Rsa,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			cfg, _, _ := getConfig(tt.filename, "-service", "http://localhost:80", false, "us-west-2")
			assert.Equal(t, cfg.SshHostKeyType, tt.hostKeyType)
		})
	}
}

func TestOptionsWithSiaDirs(t *testing.T) {
	cfg, cfgAccount, _ := getConfig("data/sia_config_ssh_ecdsa", "-service", "http://localhost:80", false, "us-west-2")
	assert.Equal(t, "/var/athenz/keys", cfg.SiaKeyDir)
	assert.Equal(t, "/var/athenz/certs", cfg.SiaCertDir)
	assert.Equal(t, "/var/athenz/tokens", cfg.SiaTokenDir)
	assert.Equal(t, "/var/athenz/backup", cfg.SiaBackupDir)
	assert.Equal(t, "/var/athenz/main", cfg.SiaMainDir)

	opts, e := setOptions(cfg, cfgAccount, nil, "/tmp", "1.0.0")
	require.Nilf(t, e, "error should not be thrown, error: %v", e)
	assert.Equal(t, "/var/athenz/keys", opts.KeyDir)
	assert.Equal(t, "/var/athenz/certs", opts.CertDir)
	assert.Equal(t, "/var/athenz/tokens", opts.TokenDir)
	assert.Equal(t, "/var/athenz/backup", opts.BackupDir)
	assert.Equal(t, "/var/athenz/main", opts.MainDir)
}

func TestOptionsWithServiceOnlySetup(t *testing.T) {
	// Mock the metadata endpoints
	router := http.NewServeMux()
	router.HandleFunc("/latest/meta-data/iam/info", func(w http.ResponseWriter, r *http.Request) {
log.Println("Called /latest/meta-data/iam/info")
		io.WriteString(w, iamAccessProfileJsonServiceNameOnly)
	})
	router.HandleFunc("/latest/meta-data/tags/instance/athenz-domain", func(w http.ResponseWriter, r *http.Request) {
log.Println("Called /latest/meta-data/tags/instance/athenz-domain")
		io.WriteString(w, "athenz")
	})

	metaServer := httptest.NewServer(router)
	defer metaServer.Close()

	configAccount, profileConfig, err := InitProfileConfig(metaServer.URL, "-service", "@")
	require.Nilf(t, err, "error should be empty, error: %v", err)

	opts, e := setOptions(nil, configAccount, profileConfig, "/tmp", "1.0.0")
	require.Nilf(t, e, "error should be empty, error: %v", e)
	require.NotNil(t, opts, "should be able to get Options")

	// Make sure one service is set
	assert.Equal(t, len(opts.Services), 1)
	assert.True(t, opts.OmitDomain)
	assert.Equal(t, opts.Domain, "athenz")
	assert.Equal(t, opts.Name, "athenz.hockey")
	assert.Equal(t, opts.Profile, "test-profile")

	assert.Equal(t, opts.Threshold, sc.DefaultThreshold)
	assert.Equal(t, opts.SshThreshold, sc.DefaultThreshold)
}

func TestOptionsWithKeyTypeConfig(t *testing.T) {
	cfg, cfgAccount, err := getConfig("data/sia_key_type", "-service", "http://localhost:80", false, "us-west-2")
	require.Nilf(t, err, "error should not be thrown, error: %v", err)
	opts, e := setOptions(cfg, cfgAccount, nil, "/tmp", "1.0.0")
	require.Nilf(t, e, "error should not be thrown, error: %v", e)

	assert.Equal(t, key.MLDSA65, opts.KeyType)
	assert.Equal(t, "host_x509_ml_dsa", opts.X509SignerKey)
	require.Equal(t, 2, len(opts.Services))
	for _, svc := range opts.Services {
		switch svc.Name {
		case "api":
			assert.Equal(t, key.MLDSA65, svc.KeyType)
			assert.Equal(t, "host_x509_ml_dsa", svc.X509SignerKey)
		case "backend":
			assert.Equal(t, key.EC, svc.KeyType)
			assert.Equal(t, "host_x509_ec", svc.X509SignerKey)
		default:
			t.Errorf("unexpected service: %s", svc.Name)
		}
	}
	require.Equal(t, 2, len(opts.Roles))
	for _, role := range opts.Roles {
		switch role.Name {
		case "sports:role.readers":
			assert.Equal(t, key.MLDSA65, role.KeyType)
			assert.Equal(t, "role_x509_ml_dsa", role.X509SignerKey)
		case "sports:role.writers":
			assert.Equal(t, key.EC, role.KeyType)
			assert.Equal(t, "host_x509_ec", role.X509SignerKey)
		default:
			t.Errorf("unexpected role: %s", role.Name)
		}
	}
}

func TestOptionsDefaultKeyType(t *testing.T) {
	cfg, cfgAccount, err := getConfig("data/sia_generate_role_key", "-service", "http://localhost:80", false, "us-west-2")
	require.Nilf(t, err, "error should not be thrown, error: %v", err)
	opts, e := setOptions(cfg, cfgAccount, nil, "/tmp", "1.0.0")
	require.Nilf(t, e, "error should not be thrown, error: %v", e)
	assert.Equal(t, key.Type(""), opts.KeyType)
	assert.Equal(t, "", opts.X509SignerKey)
	for _, svc := range opts.Services {
		assert.Equal(t, key.Type(""), svc.KeyType)
		assert.Equal(t, "", svc.X509SignerKey)
	}
	for _, role := range opts.Roles {
		assert.Equal(t, key.Type(""), role.KeyType)
		assert.Equal(t, "", role.X509SignerKey)
	}
}

func TestOptionsInvalidKeyType(t *testing.T) {
	for _, file := range []string{"data/sia_key_type_invalid", "data/sia_key_type_invalid_service"} {
		cfg, cfgAccount, err := getConfig(file, "-service", "http://localhost:80", false, "us-west-2")
		require.Nilf(t, err, "error should not be thrown, error: %v", err)
		_, e := setOptions(cfg, cfgAccount, nil, "/tmp", "1.0.0")
		assert.NotNil(t, e, file)
	}
}

func TestInitEnvConfigKeyType(t *testing.T) {
	os.Setenv("ATHENZ_SIA_KEY_TYPE", "ml-dsa-87")
	os.Setenv("ATHENZ_SIA_X509_CERT_SIGNER_KEY_ID", "host_x509_ml_dsa")
	defer os.Unsetenv("ATHENZ_SIA_KEY_TYPE")
	defer os.Unsetenv("ATHENZ_SIA_X509_CERT_SIGNER_KEY_ID")

	cfg := &sc.Config{}
	_, _, _ = InitEnvConfig(cfg, MockAWSProvider{Name: "athenz.aws.us-west-2"})
	assert.Equal(t, "ml-dsa-87", cfg.KeyType)
	assert.Equal(t, "host_x509_ml_dsa", cfg.X509SignerKey)

	// values from the config file are not overridden
	cfg = &sc.Config{KeyType: "ec", X509SignerKey: "file_signer"}
	_, _, _ = InitEnvConfig(cfg, MockAWSProvider{Name: "athenz.aws.us-west-2"})
	assert.Equal(t, "ec", cfg.KeyType)
	assert.Equal(t, "file_signer", cfg.X509SignerKey)
}
