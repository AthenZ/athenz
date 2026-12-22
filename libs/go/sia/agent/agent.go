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
	"bufio"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/AthenZ/athenz/clients/go/zts"
	"github.com/AthenZ/athenz/libs/go/athenzutils"
	"github.com/AthenZ/athenz/libs/go/sia/access/config"
	"github.com/AthenZ/athenz/libs/go/sia/access/tokens"
	sc "github.com/AthenZ/athenz/libs/go/sia/config"
	"github.com/AthenZ/athenz/libs/go/sia/host/provider"
	"github.com/AthenZ/athenz/libs/go/sia/http"
	"github.com/AthenZ/athenz/libs/go/sia/options"
	"github.com/AthenZ/athenz/libs/go/sia/otel"
	"github.com/AthenZ/athenz/libs/go/sia/pki/key"
	"github.com/AthenZ/athenz/libs/go/sia/sds"
	"github.com/AthenZ/athenz/libs/go/sia/ssh/hostkey"
	"github.com/AthenZ/athenz/libs/go/sia/util"
	"github.com/ardielle/ardielle-go/rdl"
	"github.com/cenkalti/backoff"
)

const defaultSiaMainDir = "/var/lib/sia"

// getSiaMainDir returns the sia main directory which holds athenz.conf
// and the done files. It defaults to /var/lib/sia unless overridden by
// the sia_main_dir configuration setting.
func getSiaMainDir(opts *sc.Options) string {
	if opts != nil && opts.MainDir != "" {
		return opts.MainDir
	}
	return defaultSiaMainDir
}

func readCertificate(certFile string) (*x509.Certificate, error) {
	data, err := os.ReadFile(certFile)
	if err != nil {
		return nil, err
	}
	var block *pem.Block
	block, _ = pem.Decode(data)
	if block == nil {
		return nil, nil
	}
	return x509.ParseCertificate(block.Bytes)
}

func GetPrevRoleCertDates(certFile string) (*rdl.Timestamp, *rdl.Timestamp, error) {
	prevRolCert, err := readCertificate(certFile)
	if err != nil {
		return nil, nil, err
	}

	notBefore := &rdl.Timestamp{
		Time: prevRolCert.NotBefore,
	}

	notAfter := &rdl.Timestamp{
		Time: prevRolCert.NotAfter,
	}

	log.Printf("Existing role cert %s, not before: %s, not after: %s\n", certFile, notBefore.String(), notAfter.String())
	return notBefore, notAfter, nil
}

func RoleKey(rotateKey bool, roleKey, svcKey string) (crypto.Signer, error) {
	privateKey, _, err := RoleKeyWithType(rotateKey, roleKey, svcKey, "")
	return privateKey, err
}

// RoleKeyWithType returns the private key for a role certificate. A new key
// of the given type is generated if rotation is requested or the existing
// role key is not of the requested type. Otherwise, the existing role key or
// the service key is returned. The returned boolean is true if a new key was
// generated.
func RoleKeyWithType(rotateKey bool, roleKey, svcKey string, keyType key.Type) (crypto.Signer, bool, error) {
	if rotateKey {
		privateKey, err := util.GeneratePrivateKey(keyType)
		return privateKey, err == nil, err
	} else if roleKey != "" && util.FileExists(roleKey) {
		return util.PrivateKeyWithType(roleKey, false, keyType)
	} else {
		privateKey, err := util.PrivateKeyFromFile(svcKey)
		return privateKey, false, err
	}
}

func GetRequiredRoleCertificates(ztsUrl string, opts *sc.Options) error {
	// if we're asked to make sure all role certificates are present
	// we're going to retry in case of any failures every 20 seconds
	// for up to 3 minutes before we give up and return failure
	for i := 0; i < 9; i++ {
		_, failures := GetRoleCertificates(ztsUrl, opts)
		if len(failures) == 0 {
			util.TouchDoneFile(getSiaMainDir(opts), "rolecert")
			return nil
		}
		log.Println("Required GetRoleCertificates failed, retrying in 20 seconds")
		time.Sleep(20 * time.Second)
	}
	return fmt.Errorf("required GetRoleCertificates failed after 3 minutes")
}

func GetRoleCertificates(ztsUrl string, opts *sc.Options) (int, []string) {

	//initialize our return state to success
	failures := make([]string, 0)
	tracker := http.GetStatusTracker()

	for _, role := range opts.Roles {
		var roleRequest = new(zts.RoleCertificateRequest)

		svcKeyFile := util.GetSvcKeyFileName(opts.KeyDir, role.SvcKeyFilename, opts.Domain, role.Service)
		svcCertFile := util.GetSvcCertFileName(opts.CertDir, role.SvcCertFilename, opts.Domain, role.Service)

		client, err := util.ZtsClient(ztsUrl, opts.ZTSServerName, svcKeyFile, svcCertFile, opts.ZTSCACertFile)
		if err != nil {
			log.Printf("unable to initialize ZTS Client with url %s for role %s, err: %v\n", ztsUrl, role.Name, err)
			failures = append(failures, role.Name)
			continue
		}
		client.AddCredentials("User-Agent", opts.Version)

		var privateKey crypto.Signer
		newRoleKey := false
		if opts.GenerateRoleKey {
			privateKey, newRoleKey, err = RoleKeyWithType(opts.RotateKey, role.RoleKeyFilename, svcKeyFile, role.KeyType)
		} else {
			privateKey, err = util.PrivateKeyFromFile(svcKeyFile)
		}
		if err != nil {
			log.Printf("unable to read private key role %s, err: %v\n", role.Name, err)
			failures = append(failures, role.Name)
			continue
		}

		emailDomain := ""
		if opts.RolePrincipalEmail {
			emailDomain = opts.ZTSCloudDomains[0]
		}
		roleCertReqOptions := &util.RoleCertReqOptions{
			Country:            opts.CertCountryName,
			OrgName:            opts.CertOrgName,
			Domain:             opts.Domain,
			Service:            role.Service,
			RoleName:           role.Name,
			InstanceId:         opts.InstanceId,
			Provider:           opts.Provider.GetName(),
			EmailDomain:        emailDomain,
			SpiffeTrustDomain:  opts.SpiffeTrustDomain,
			SpiffeURIFormatter: opts.SpiffeURIFormatter,
		}
		csr, err := util.GenerateRoleCertCSR(privateKey, roleCertReqOptions)
		if err != nil {
			log.Printf("unable to generate CSR for %s, err: %v\n", role.Name, err)
			failures = append(failures, role.Name)
			continue
		}
		roleRequest.Csr = csr
		if role.X509SignerKey != "" {
			roleRequest.X509CertSignerKeyId = zts.SimpleName(role.X509SignerKey)
		}
		if role.ExpiryTime > 0 {
			roleRequest.ExpiryTime = int64(role.ExpiryTime)
		}

		notBefore, notAfter, _ := GetPrevRoleCertDates(role.RoleCertFilename)
		roleRequest.PrevCertNotBefore = notBefore
		roleRequest.PrevCertNotAfter = notAfter
		if notBefore != nil && notAfter != nil {
			log.Printf("Previous Role Cert Not Before date: %s, Not After date: %s\n", notBefore, notAfter)
		}

		//"rolename": "athenz.fp:role.readers"
		//from the rolename, domain is athenz.fp
		//role is readers
		roleCert, err := client.PostRoleCertificateRequestExt(roleRequest)
		if err != nil {
			log.Printf("PostRoleCertificateRequest failed for %s, err: %v\n", role.Name, err)
			// Record failure
			tracker.RecordRefreshFailure(role.Name, err)
			failures = append(failures, role.Name)
			continue
		}
		roleKeyBytes := util.PrivatePem(privateKey)
		// a new role key generated because of a key type change must be written like a rotated key
		err = util.SaveRoleCertKey([]byte(roleKeyBytes), []byte(roleCert.X509Certificate), role.RoleKeyFilename, role.RoleCertFilename, svcKeyFile, role.Name, role.Uid, role.Gid, role.FileMode, opts.GenerateRoleKey, opts.RotateKey || newRoleKey, opts.BackupDir, opts.FileDirectUpdate)
		if err != nil {
			log.Printf("Unable to save role cert key for role %s, err: %v\n", role.Name, err)
			// Record failure
			tracker.RecordRefreshFailure(role.Name, err)
			failures = append(failures, role.Name)
			continue
		}
		// Record success
		tracker.RecordRefreshSuccess(role.Name, role.RoleCertFilename)
	}
	otel.RecordAgentCommandResult("GetRoleCertificates", len(failures) == 0)
	log.Printf("SIA processed %d (failures %d) role certificate requests\n", len(opts.Roles), len(failures))
	return len(opts.Roles), failures
}

func RegisterInstance(ztsUrl string, opts *sc.Options, docExpiryCheck bool) error {

	//special handling for VM instances ( EC2 / GCE )
	//before we process our register event we need to check to
	//see if our timestamp in our document is less than 30 mins
	//ago otherwise ZTS server will reject the request and there
	//is no point of processing the request
	if docExpiryCheck && shouldSkipRegister(opts) {
		return fmt.Errorf("identity document has expired (30 min timeout). ZTS will not register this instance. Please relaunch or stop and start your instance to refesh its identity document")
	}

	for _, svc := range opts.Services {
		err := registerService(svc, ztsUrl, opts)
		if err != nil {
			return fmt.Errorf("unable to register identity for svc: %q, error: %v", svc.Name, err)
		}
	}
	return nil
}

func RefreshInstance(ztsUrl string, opts *sc.Options) error {
	for _, svc := range opts.Services {
		err := refreshService(svc, ztsUrl, opts)
		if err != nil {
			return fmt.Errorf("unable to refresh identity for svc: %q, error: %v", svc.Name, err)
		}
	}
	return nil
}

func getServiceHostname(opts *sc.Options, svc sc.Service, fqdn bool) string {
	if !opts.SanDnsHostname {
		return ""
	}
	hostname := opts.Provider.GetHostname(fqdn)
	if hostname == "" {
		log.Println("No hostname configured for the instance")
		return ""
	}
	//if the hostname contains multiple components then we'll
	//return our hostname as is
	if strings.Contains(hostname, ".") {
		return hostname
	}
	//otherwise, we'll generate one based on the format
	//<hostname>.<service>.<domain>.<suffix> only if the
	//suffix is properly configured since we might be having
	//multiple suffix values
	if opts.HostnameSuffix == "" {
		// if our initial request was without fqdn then we're
		// going to retry with the fqdn otherwise we'll just
		// return an empty string
		if fqdn {
			log.Printf("No hostname suffix configured for the instance: %s\n", hostname)
			return ""
		} else {
			return getServiceHostname(opts, svc, true)
		}
	}

	hyphenDomain := strings.Replace(opts.Domain, ".", "-", -1)
	return fmt.Sprintf("%s.%s.%s.%s", hostname, svc.Name, hyphenDomain, opts.HostnameSuffix)
}

func registerService(svc sc.Service, ztsUrl string, opts *sc.Options) error {
	err := registerSvc(svc, ztsUrl, opts)
	otel.RecordAgentCommandResult("RegisterService", err == nil)
	return err
}

func registerSvc(svc sc.Service, ztsUrl string, opts *sc.Options) error {

	privateKey, err := util.GeneratePrivateKey(svc.KeyType)
	if err != nil {
		return err
	}

	//if ssh support is enabled then we need to generate the csr
	//it is also generated for the primary service only
	hostname := getServiceHostname(opts, svc, false)
	sshCertRequest, sshCsr, err := generateSshRequest(opts, svc.Name, hostname)
	if err != nil {
		return err
	}

	//if the user hasn't configured to include the san dns hostname
	//then we're going to reset the hostname value to an empty string
	if !opts.SanDnsHostname {
		hostname = ""
	}
	serviceName := fmt.Sprintf("%s.%s", opts.Domain, svc.Name)
	svcCertReqOptions := &util.SvcCertReqOptions{
		Country:            opts.CertCountryName,
		OrgName:            opts.CertOrgName,
		Domain:             opts.Domain,
		Service:            svc.Name,
		CommonName:         serviceName,
		Account:            opts.Account,
		InstanceId:         opts.InstanceId,
		InstanceName:       opts.InstanceName,
		Provider:           opts.Provider.GetName(),
		Hostname:           hostname,
		SpiffeTrustDomain:  opts.SpiffeTrustDomain,
		SpiffeNamespace:    opts.SpiffeNamespace,
		AddlSanDNSEntries:  opts.AddlSanDNSEntries,
		EmailAddresses:     opts.EmailAddresses,
		ZtsDomains:         opts.ZTSCloudDomains,
		WildCardDnsName:    opts.SanDnsWildcard,
		InstanceIdSanDNS:   opts.InstanceIdSanDNS,
		SpiffeURIFormatter: opts.SpiffeURIFormatter,
	}
	if opts.PrivateIp != "" {
		svcCertReqOptions.IpList = []string{opts.PrivateIp}
	}
	csr, err := util.GenerateSvcCertCSR(privateKey, svcCertReqOptions)
	if err != nil {
		return err
	}
	attestData, err := opts.Provider.CloudAttestationData(setUpAttestationRequest(opts, svc.Name, ztsUrl))
	if err != nil {
		log.Printf("Failed to get attestation data to prove the identity, err:%v\n", err)
		return err
	}

	athenzJwk := true
	athenzJwkModified := util.GetAthenzJwkConfModTime(getSiaMainDir(opts))

	info := &zts.InstanceRegisterInformation{
		Provider:          zts.ServiceName(opts.Provider.GetName()),
		Domain:            zts.DomainName(opts.Domain),
		Service:           zts.SimpleName(svc.Name),
		Csr:               csr,
		Ssh:               sshCsr,
		SshCertRequest:    sshCertRequest,
		AttestationData:   attestData,
		AthenzJWK:         &athenzJwk,
		AthenzJWKModified: &athenzJwkModified,
		Hostname:          zts.DomainName(hostname),
		Namespace:         zts.SimpleName(opts.SpiffeNamespace),
	}
	if svc.X509SignerKey != "" {
		info.X509CertSignerKeyId = zts.SimpleName(svc.X509SignerKey)
	}
	if svc.ExpiryTime > 0 && svc.ExpiryTime <= math.MaxInt32 {
		expiryTime := int32(svc.ExpiryTime)
		info.ExpiryTime = &expiryTime
	}

	client, err := util.ZtsClient(ztsUrl, opts.ZTSServerName, "", "", opts.ZTSCACertFile)
	if err != nil {
		return err
	}
	client.AddCredentials("User-Agent", opts.Version)
	tracker := http.GetStatusTracker()

	ident, _, err := client.PostInstanceRegisterInformation(info)
	if err != nil {
		log.Printf("Unable to do PostInstanceRegisterInformation, err: %v\n", err)
		tracker.RecordRefreshFailure(serviceName, err)
		return err
	}
	svcKeyFile := util.GetSvcKeyFileName(opts.KeyDir, svc.KeyFilename, opts.Domain, svc.Name)
	err = util.UpdateFile(svcKeyFile, []byte(util.PrivatePem(privateKey)), svc.Uid, svc.Gid, 0440, opts.FileDirectUpdate, true)
	if err != nil {
		tracker.RecordRefreshFailure(serviceName, err)
		return err
	}
	svcCertFile := util.GetSvcCertFileName(opts.CertDir, svc.CertFilename, opts.Domain, svc.Name)
	err = util.UpdateFile(svcCertFile, []byte(ident.X509Certificate), svc.Uid, svc.Gid, 0444, opts.FileDirectUpdate, true)
	if err != nil {
		tracker.RecordRefreshFailure(serviceName, err)
		return err
	}

	// Record success
	tracker.RecordRefreshSuccess(serviceName, svcCertFile)

	if opts.Services[0].Name == svc.Name {
		err = util.UpdateFile(opts.AthenzCACertFile, []byte(ident.X509CertificateSigner), svc.Uid, svc.Gid, 0444, opts.FileDirectUpdate, true)
		if err != nil {
			return err
		}
	}
	//we're not going to count ssh updates as fatal since the primary
	//task for sia to get service identity certs but we'll log the failure
	if ident.SshCertificate != "" {
		err = updateSSH(opts.SshCertFile, opts.SshConfigFile, ident.SshCertificate, opts.FileDirectUpdate)
		if err != nil {
			log.Printf("Unable to update ssh certificate, err: %v\n", err)
		}
	}

	if ident.AthenzJWK != nil {
		err = util.WriteAthenzJWKFile(ident.AthenzJWK, getSiaMainDir(opts), svc.Uid, svc.Gid)
		if err != nil {
			return err
		}
	}
	return nil
}

func setUpAttestationRequest(opts *sc.Options, service, ztsUrl string) *provider.AttestationRequest {
	return &provider.AttestationRequest{
		MetaEndPoint:                opts.MetaEndPoint,
		Domain:                      opts.Domain,
		Service:                     service,
		ZTSUrl:                      ztsUrl,
		Account:                     opts.Account,
		Region:                      opts.Region,
		OmitDomain:                  opts.OmitDomain,
		UseRegionalSTS:              opts.UseRegionalSTS,
		EC2Document:                 opts.EC2Document,
		EC2Signature:                opts.EC2Signature,
		RolePath:                    opts.RolePath,
		UseWebIdentityToken:         opts.UseWebIdentityToken,
		WebIdentityAudience:         opts.WebIdentityAudience,
		WebIdentitySigningAlgorithm: opts.WebIdentitySigningAlgorithm,
		WebIdentityDurationSeconds:  opts.WebIdentityDurationSeconds,
	}
}

func refreshService(svc sc.Service, ztsUrl string, opts *sc.Options) error {
	err := refreshSvc(svc, ztsUrl, opts)
	otel.RecordAgentCommandResult("RefreshService", err == nil)
	return err
}

// rolesShareServiceKey returns true if role certificates are issued with
// the given service's private key (generate_role_key is false)
func rolesShareServiceKey(svcName string, opts *sc.Options) bool {
	if opts.GenerateRoleKey {
		return false
	}
	for _, role := range opts.Roles {
		if role.Service == svcName {
			return true
		}
	}
	return false
}

// serviceKeyType returns the key type to request when refreshing the service
// key. If role certificates share the service key, replacing it would leave the
// existing role certificates paired with the wrong private key, so just like
// rotate_key, key type changes are not applied and the existing key is kept.
func serviceKeyType(svc sc.Service, keyFile string, opts *sc.Options) key.Type {
	if svc.KeyType == "" || !rolesShareServiceKey(svc.Name, opts) {
		return svc.KeyType
	}
	if privateKey, err := util.PrivateKeyFromFile(keyFile); err == nil {
		if existingType, _ := key.TypeOf(privateKey); existingType != svc.KeyType {
			log.Printf("Cannot change key type of %s from %q to %q since role certificates share the service key, set generate_role_key to true or register a new instance\n",
				keyFile, existingType, svc.KeyType)
		}
	}
	return ""
}

func refreshSvc(svc sc.Service, ztsUrl string, opts *sc.Options) error {

	keyFile := util.GetSvcKeyFileName(opts.KeyDir, svc.KeyFilename, opts.Domain, svc.Name)
	certFile := util.GetSvcCertFileName(opts.CertDir, svc.CertFilename, opts.Domain, svc.Name)

	privateKey, newKey, err := util.PrivateKeyWithType(keyFile, opts.RotateKey, serviceKeyType(svc, keyFile, opts))
	if err != nil {
		log.Printf("Unable to read private key from %s, err: %v\n", keyFile, err)
		return err
	}

	//if ssh support is enabled then we need to generate the csr
	//it is also generated for the primary service only
	hostname := getServiceHostname(opts, svc, false)
	sshCertRequest, sshCsr, err := generateSshRequest(opts, svc.Name, hostname)
	if err != nil {
		return err
	}

	//if the user hasn't configured to include the san dns hostname
	//then we're going to reset the hostname value to an empty string
	if !opts.SanDnsHostname {
		hostname = ""
	}
	serviceName := fmt.Sprintf("%s.%s", opts.Domain, svc.Name)
	svcCertReqOptions := &util.SvcCertReqOptions{
		Country:            opts.CertCountryName,
		OrgName:            opts.CertOrgName,
		Domain:             opts.Domain,
		Service:            svc.Name,
		CommonName:         serviceName,
		Account:            opts.Account,
		InstanceId:         opts.InstanceId,
		InstanceName:       opts.InstanceName,
		Provider:           opts.Provider.GetName(),
		Hostname:           hostname,
		SpiffeTrustDomain:  opts.SpiffeTrustDomain,
		SpiffeNamespace:    opts.SpiffeNamespace,
		AddlSanDNSEntries:  opts.AddlSanDNSEntries,
		EmailAddresses:     opts.EmailAddresses,
		ZtsDomains:         opts.ZTSCloudDomains,
		WildCardDnsName:    opts.SanDnsWildcard,
		InstanceIdSanDNS:   opts.InstanceIdSanDNS,
		SpiffeURIFormatter: opts.SpiffeURIFormatter,
	}
	if opts.PrivateIp != "" {
		svcCertReqOptions.IpList = []string{opts.PrivateIp}
	}
	csr, err := util.GenerateSvcCertCSR(privateKey, svcCertReqOptions)
	if err != nil {
		log.Printf("Unable to generate CSR for %s, err: %v\n", opts.Name, err)
		return err
	}

	attestData, err := opts.Provider.CloudAttestationData(setUpAttestationRequest(opts, svc.Name, ztsUrl))
	if err != nil {
		log.Printf("Failed to get attestation data to prove the identity, err:%v\n", err)
		return err
	}

	athenzJwk := true
	athenzJwkModified := util.GetAthenzJwkConfModTime(getSiaMainDir(opts))

	info := &zts.InstanceRefreshInformation{
		AttestationData:   attestData,
		Csr:               csr,
		Ssh:               sshCsr,
		SshCertRequest:    sshCertRequest,
		AthenzJWK:         &athenzJwk,
		AthenzJWKModified: &athenzJwkModified,
		Hostname:          zts.DomainName(hostname),
		Namespace:         zts.SimpleName(opts.SpiffeNamespace),
	}
	if svc.X509SignerKey != "" {
		info.X509CertSignerKeyId = zts.SimpleName(svc.X509SignerKey)
	}
	if svc.ExpiryTime > 0 && svc.ExpiryTime <= math.MaxInt32 {
		expiryTime := int32(svc.ExpiryTime)
		info.ExpiryTime = &expiryTime
	}

	client, err := util.ZtsClient(ztsUrl, opts.ZTSServerName, keyFile, certFile, opts.ZTSCACertFile)
	if err != nil {
		log.Printf("Unable to get ZTS Client for %s, err: %v\n", ztsUrl, err)
		return err
	}
	client.AddCredentials("User-Agent", opts.Version)
	tracker := http.GetStatusTracker()

	ident, err := client.PostInstanceRefreshInformation(zts.ServiceName(opts.Provider.GetName()), zts.DomainName(opts.Domain), zts.SimpleName(svc.Name), zts.PathElement(opts.InstanceId), info)
	if err != nil {
		log.Printf("Unable to refresh instance service certificate for %s, err: %v\n", opts.Name, err)
		tracker.RecordRefreshFailure(serviceName, err)
		return err
	}

	svcKeyBytes := util.PrivatePem(privateKey)
	svcCertBytes := []byte(ident.X509Certificate)
	// a new key generated because of a key type change must be written like a rotated key
	err = util.SaveServiceCertKey([]byte(svcKeyBytes), svcCertBytes, keyFile, certFile, serviceName, svc.Uid, svc.Gid, svc.FileMode, opts.RotateKey || newKey, opts.BackupDir, opts.FileDirectUpdate)
	if err != nil {
		tracker.RecordRefreshFailure(serviceName, err)
		return err
	}

	// Record success
	tracker.RecordRefreshSuccess(serviceName, certFile)

	if opts.Services[0].Name == svc.Name {
		err = util.UpdateFile(opts.AthenzCACertFile, []byte(ident.X509CertificateSigner), svc.Uid, svc.Gid, 0444, opts.FileDirectUpdate, true)
		if err != nil {
			return err
		}
	}
	//we're not going to count ssh updates as fatal since the primary
	//task for sia to get service identity certs but we'll log the failure
	if ident.SshCertificate != "" {
		err = updateSSH(opts.SshCertFile, opts.SshConfigFile, ident.SshCertificate, opts.FileDirectUpdate)
		if err != nil {
			log.Printf("Unable to update ssh certificate, err: %v\n", err)
		}
	}

	if ident.AthenzJWK != nil {
		err = util.WriteAthenzJWKFile(ident.AthenzJWK, getSiaMainDir(opts), svc.Uid, svc.Gid)
		if err != nil {
			return err
		}
	}
	return nil
}

func generateSshRequest(opts *sc.Options, primaryServiceName, hostname string) (*zts.SSHCertRequest, string, error) {
	var err error
	var sshCsr string
	var sshCertRequest *zts.SSHCertRequest
	if opts.Ssh && opts.Services[0].Name == primaryServiceName {
		if opts.SshHostKeyType == hostkey.Rsa {
			sshCsr, err = util.GenerateSSHHostCSR(opts.SshPubKeyFile, opts.Domain, primaryServiceName, opts.PrivateIp, opts.ZTSCloudDomains)
		} else {
			sshPrincipals := opts.SshPrincipals
			// additional ssh host principals are added on best effort basis, hence error below is ignored.
			additionalSshHostPrincipals, _ := opts.Provider.GetAdditionalSshHostPrincipals(opts.MetaEndPoint)
			if additionalSshHostPrincipals != "" {
				if sshPrincipals != "" {
					sshPrincipals = sshPrincipals + "," + additionalSshHostPrincipals
				} else {
					sshPrincipals = additionalSshHostPrincipals
				}
			}
			sshCertRequest, err = util.GenerateSSHHostRequest(opts.SshPubKeyFile, opts.Domain, primaryServiceName, hostname, opts.PrivateIp, opts.InstanceId, sshPrincipals, opts.ZTSCloudDomains)
		}
	}
	return sshCertRequest, sshCsr, err
}

// sshdPath returns the path to the sshd binary. sshd lives in /usr/sbin,
// a directory that util.GetUtilPath does not search.
func sshdPath() string {
	sshd := "/usr/sbin/sshd"
	if _, err := os.Stat(sshd); err == nil {
		return sshd
	}
	return "sshd"
}

// sshdCommandTimeout bounds each sshd and systemctl command. they run in
// the certificate refresh loop, so a hung command must not stop all
// further certificate refreshes.
var sshdCommandTimeout = 30 * time.Second

// runCommand runs the given command, killing it if it does not complete
// within sshdCommandTimeout, and returns its combined output.
func runCommand(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), sshdCommandTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return out, fmt.Errorf("%s timed out after %v", name, sshdCommandTimeout)
	}
	return out, err
}

// validateSshdConfig runs sshd in test mode to check the configuration
// and the host keys and certificates it refers to. sshd re-executes itself
// on SIGHUP and on a restart, so if the configuration is broken the new
// sshd exits and no one can log in to the host to fix it. if siad manages
// an sshd config file, that file is the one tested. otherwise sshd tests
// its default config file.
func validateSshdConfig(sshConfigFile string) error {
	args := []string{"-t"}
	if sshConfigFile != "" {
		args = append(args, "-f", sshConfigFile)
	}
	out, err := runCommand(sshdPath(), args...)
	if err != nil {
		return fmt.Errorf("sshd configuration test failed: %v, output: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func runSystemctl(action, unit string) error {
	out, err := runCommand(util.GetUtilPath("systemctl"), action, unit)
	if err != nil {
		return fmt.Errorf("systemctl %s %s: %v, output: %s", action, unit, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// sshdUnits lists the names of the ssh service unit: sshd on rhel, fedora
// and amazon linux, ssh on debian and ubuntu. debian based systems declare
// sshd as an alias, but the alias only exists while the unit is enabled.
var sshdUnits = []string{"sshd", "ssh"}

// variables so that the tests can replace the commands that are executed
var (
	sshdConfigCheck = validateSshdConfig
	sshdSystemctl   = runSystemctl
)

// controlSshd runs the given systemctl action for the ssh service only
// after the sshd configuration test passes. if the test fails, sshd is
// left running with its current configuration and certificate.
func controlSshd(action, sshConfigFile string) error {
	if err := sshdConfigCheck(sshConfigFile); err != nil {
		return fmt.Errorf("not running systemctl %s for sshd: %v", action, err)
	}
	var errs []string
	for _, unit := range sshdUnits {
		err := sshdSystemctl(action, unit)
		if err == nil {
			return nil
		}
		errs = append(errs, err.Error())
	}
	return fmt.Errorf("unable to %s the ssh service: %s", action, strings.Join(errs, "; "))
}

func restartSshdService(sshConfigFile string) error {
	return controlSshd("restart", sshConfigFile)
}

// reloadSshdService asks systemd to reload sshd, which sends it a SIGHUP.
// sshd loads its host certificates only at start up or on SIGHUP, so
// without a reload it keeps serving the old certificate after a renewal.
// a reload does not drop established sessions.
func reloadSshdService(sshConfigFile string) error {
	return controlSshd("reload", sshConfigFile)
}

func updateSSH(sshCertFile, sshConfigFile, hostCert string, fileDirectUpdate bool) error {

	//write the host cert file
	err := util.UpdateFile(sshCertFile, []byte(hostCert), 0, 0, 0644, fileDirectUpdate, true)
	if err != nil {
		return err
	}
	return activateSSHCert(sshCertFile, sshConfigFile)
}

// activateSSHCert makes sshd serve the host certificate that was just
// written to sshCertFile. if siad manages the sshd config file, it adds
// the HostCertificate line and restarts sshd, or reloads sshd if the line
// is already present. if it does not, the operator has configured sshd to
// use the certificate, so sshd is reloaded to pick up the new certificate.
func activateSSHCert(sshCertFile, sshConfigFile string) error {

	//sshd only reads its host certificates at start up or on SIGHUP, so
	//without a config file to manage we just reload it
	if sshConfigFile == "" {
		return reloadSshdService("")
	}

	//Now update the config file, if needed. The format of the line we're going
	//to insert is HostCertificate <sshCertFile>. so we'll see if the line exists
	//or not and if not we'll insert one at the end of the file
	configPresent, err := hostCertificateLinePresent(sshConfigFile, sshCertFile)
	if err != nil {
		log.Printf("unable to check host certificate line for %s - error %v\n", sshConfigFile, err)
		return err
	}
	if configPresent {
		//sshd is already configured with our certificate, so reload it
		//to pick up the renewed certificate
		return reloadSshdService(sshConfigFile)
	}
	//update the sshconfig file to include HostCertificate line
	err = updateSSHConfigFile(sshConfigFile, sshCertFile)
	if err != nil {
		return err
	}
	//and restart sshd to notice the changes.
	return restartSshdService(sshConfigFile)
}

func updateSSHConfigFile(sshConfigFile, sshCertFile string) error {
	//update the sshd config file to include HostCertificate line
	file, err := os.OpenFile(sshConfigFile, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	defer file.Close()
	certLine := fmt.Sprintf("\nHostCertificate %s\n", sshCertFile)
	_, err = file.Write([]byte(certLine))
	if err != nil {
		return err
	}
	return nil
}

func hostCertificateLinePresent(sshConfigFile, sshCertFile string) (bool, error) {

	certLine := fmt.Sprintf("HostCertificate %s", sshCertFile)
	file, err := os.Open(sshConfigFile)
	if err != nil {
		return false, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Split(bufio.ScanLines)
	for scanner.Scan() {
		line := strings.Trim(scanner.Text(), " \t")
		if strings.HasPrefix(line, certLine) {
			log.Printf("ssh configuration file already includes expected line: %s\n", line)
			return true, nil
		}
	}
	return false, nil
}

func SetupAgent(opts *sc.Options, siaAgentDir, siaLinkDir string) {

	//first, let's determine if we need to drop our privileges
	//since it requires us to create the directories with the
	//specified ownership
	runUid, runGid := options.GetRunsAsUidGid(opts)

	//make sure all component directories exist and have required ownership
	err := util.SetupSIADir(siaAgentDir, runUid, runGid)
	if err != nil {
		log.Printf("Unable to setup SIA Agent directory '%s': %v\n", siaAgentDir, err)
	}
	//if we have a link directory specified then we'll create that as well
	if siaLinkDir != "" && !util.FileExists(siaLinkDir) {
		err = os.Symlink(siaAgentDir, siaLinkDir)
		if err != nil {
			log.Printf("Unable to symlink SIA directory '%s': %v\n", siaLinkDir, err)
		}
	}
	if siaAgentDir != getSiaMainDir(opts) {
		err = util.SetupSIADir(getSiaMainDir(opts), runUid, runGid)
		if err != nil {
			log.Printf("Unable to setup SIA Main directory '%s': %v\n", getSiaMainDir(opts), err)
		}
	}
	err = util.SetupSIADir(opts.KeyDir, runUid, runGid)
	if err != nil {
		log.Printf("Unable to setup SIA Key directory '%s': %v\n", opts.KeyDir, err)
	}
	err = util.SetupSIADir(opts.CertDir, runUid, runGid)
	if err != nil {
		log.Printf("Unable to setup SIA Cert directory '%s': %v\n", opts.CertDir, err)
	}
	err = util.SetupSIADir(opts.TokenDir, runUid, runGid)
	if err != nil {
		log.Printf("Unable to setup SIA Token directory '%s': %v\n", opts.TokenDir, err)
	}
	err = util.SetupSIADir(opts.BackupDir, runUid, runGid)
	if err != nil {
		log.Printf("Unable to setup SIA Backup directory '%s': %v\n", opts.BackupDir, err)
	}

	//check to see if we need to drop our privileges and
	//run as the specific group id
	if runGid != -1 {
		if err := util.SyscallSetGid(runGid); err != nil {
			log.Printf("unable to drop privileges to group %d, error: %v\n", runGid, err)
		}
	}
	// same check for the user id
	if runUid != -1 {
		if err := util.SyscallSetUid(runUid); err != nil {
			log.Printf("unable to drop privileges to user %d, error: %v\n", runUid, err)
		}
	}
}

func RunAgent(siaCmds, ztsUrl string, opts *sc.Options) {
	// Start oTel provider and return a shutdown function.
	// If the TLS connection to the oTel collector is not ready,
	// it will start a go routine to wait for the TLS files to be ready.
	// If the oTel exporting endpoint is not configured, it will do nothing and return a nil shutdown function.
	oTelProviderShutdown := otel.StartOTelProvider(opts.OTel)
	defer oTelProviderShutdown(context.Background())

	log.Printf("sia command line arguments specified: '%s'\n", siaCmds)
	cmds := strings.Split(siaCmds, ",")
	for _, cmd := range cmds {
		runAgentCommand(cmd, ztsUrl, opts)
	}
}

func runAgentCommand(siaCmd, ztsUrl string, opts *sc.Options) {
	//make sure the meta endpoint is configured by the caller
	if opts.MetaEndPoint == "" {
		log.Fatalf("meta endpoint not configured")
	}

	//the default value is to rotate once every day since our
	//server and role certs are valid for 30 days by default
	rotationInterval := time.Duration(opts.RefreshInterval) * time.Minute

	svcs := options.GetSvcNames(opts.Services)

	// Initialize status tracker
	tracker := http.GetStatusTracker()
	tracker.Initialize(opts)

	tokenOpts, err := tokenOptions(opts, ztsUrl)
	if err != nil {
		log.Printf("%s\n", err.Error())
	}
	cmd, skipErrors := util.ParseSiaCmd(siaCmd)
	switch cmd {
	case "rolecert":
		count, failures := GetRoleCertificates(ztsUrl, opts)
		if len(failures) != 0 {
			util.ExecuteScript(opts.RunAfterCertsErrParts, strings.Join(failures, ","), false)
			if !skipErrors {
				log.Fatalf("unable to fetch %d out of %d requested role certificates\n", len(failures), count)
			}
		}
		if count != 0 {
			util.ExecuteScript(opts.RunAfterCertsOkParts, "", opts.RunAfterFailExit)
		}
		util.TouchDoneFile(getSiaMainDir(opts), "rolecert")
	case "token":
		if tokenOpts != nil {
			err := fetchAccessToken(tokenOpts)
			if err != nil {
				util.ExecuteScript(opts.RunAfterTokensErrParts, err.Error(), false)
				if !skipErrors {
					log.Fatalf("Unable to fetch access tokens, err: %v\n", err)
				}
			}
			util.ExecuteScript(opts.RunAfterTokensOkParts, "", opts.RunAfterFailExit)
		} else {
			log.Print("unable to fetch access tokens, invalid or missing configuration")
		}
		util.TouchDoneFile(getSiaMainDir(opts), "token")
	case "post", "register":
		err := RegisterInstance(ztsUrl, opts, false)
		if err != nil {
			log.Fatalf("Unable to register identity, err: %v\n", err)
		}
		util.ExecuteScript(opts.RunAfterCertsOkParts, "", opts.RunAfterFailExit)
		util.TouchDoneFile(getSiaMainDir(opts), "register")
		log.Printf("identity registered for services: %s\n", svcs)
	case "rotate", "refresh":
		err = RefreshInstance(ztsUrl, opts)
		if err != nil {
			log.Fatalf("Refresh identity failed, err: %v\n", err)
		}
		util.ExecuteScript(opts.RunAfterCertsOkParts, "", opts.RunAfterFailExit)
		util.TouchDoneFile(getSiaMainDir(opts), "refresh")
		log.Printf("Identity successfully refreshed for services: %s\n", svcs)
	case "init":
		err := RegisterInstance(ztsUrl, opts, false)
		if err != nil {
			log.Fatalf("Unable to register identity, err: %v\n", err)
		}
		log.Printf("identity registered for services: %s\n", svcs)
		count, failures := GetRoleCertificates(ztsUrl, opts)
		if len(failures) != 0 {
			util.ExecuteScript(opts.RunAfterCertsErrParts, strings.Join(failures, ","), false)
			if !skipErrors {
				log.Fatalf("unable to fetch %d out of %d requested role certificates\n", len(failures), count)
			}
		}
		util.ExecuteScript(opts.RunAfterCertsOkParts, "", opts.RunAfterFailExit)
		if tokenOpts != nil {
			err := fetchAccessToken(tokenOpts)
			if err != nil {
				util.ExecuteScript(opts.RunAfterTokensErrParts, err.Error(), false)
				if !skipErrors {
					log.Fatalf("Unable to fetch access tokens, err: %v\n", err)
				}
			}
			util.ExecuteScript(opts.RunAfterTokensOkParts, "", opts.RunAfterFailExit)
		}
		util.TouchDoneFile(getSiaMainDir(opts), "init")
	default:
		// we're going to iterate through our configured services.
		// if the service key and certificate files exist then we're
		// going to refresh the identity, otherwise we're going to
		// register it. before registration, we'll verify that we
		// haven't passed our 30-min server enforced timeout since
		// there is no point to contact ZTS if it's going to reject it
		// for any refresh operations, we're going to skip any failures
		// since the existing file on disk is still valid, and we can
		// refresh during the next daily run.
		initialSvcCertSetup := true
		for _, svc := range opts.Services {
			if serviceAlreadyRegistered(opts, svc) {
				err = refreshService(svc, ztsUrl, opts)
				if err != nil {
					log.Printf("unable to refresh identity for svc: %q, error: %v", svc.Name, err)
				}
			} else {
				if shouldSkipRegister(opts) {
					log.Fatalf("identity document has expired (30 min timeout). ZTS will not register this instance. Please relaunch or stop and start your instance to refesh its identity document")
				}
				err = registerService(svc, ztsUrl, opts)
				if err != nil {
					log.Fatalf("unable to register identity for svc: %q, error: %v", svc.Name, err)
				}
			}
		}

		initialRoleCertSetup := false
		if opts.RoleCertsRequired {
			// if we have role certs required then we need to fetch them
			// and update our files accordingly before we notify systemd
			err = GetRequiredRoleCertificates(ztsUrl, opts)
			if err != nil {
				log.Fatalf("unable to fetch required role certificates, err: %v\n", err)
			}
			initialRoleCertSetup = true
		}

		util.NotifySystemdReadyForCommand(cmd, "systemd-notify")
		log.Printf("Identity established for services: %s\n", svcs)

		stop := make(chan struct{})
		errors := make(chan error, 1)
		certUpdates := make(chan bool, 1)

		// keep track of failed counts for refresh operations. Since we typically
		// get certs valid for several days, there is no need to exit immediately
		// and keep retrying. instead, we'll just skip this run and retry again
		// in the configured number of minutes (based on the refresh interval)
		failedRefreshCount := 0

		go func() {
			for {
				// if we just did our initial setup there is no point
				// to refresh the certs again. so we are going to skip
				// this time around and refresh certs next time

				if !initialSvcCertSetup {
					err = RefreshInstance(ztsUrl, opts)
					if err != nil {
						failedRefreshCount++
						if shouldExitRightAway(failedRefreshCount, opts) {
							errors <- fmt.Errorf("refresh identity failed: %v\n", err)
							return
						} else {
							util.ExecuteScriptWithoutBlock(opts.RunAfterCertsErrParts, svcs, false)
							log.Printf("refresh identity failed for svcs %s, error: %v\n", svcs, err)
							log.Printf("refresh will be retried in %d minutes, failure %d of %d\n", opts.RefreshInterval, failedRefreshCount, opts.FailCountForExit)
						}
					} else {
						failedRefreshCount = 0
						log.Printf("identity successfully refreshed for services: %s\n", svcs)
					}
				}
				initialSvcCertSetup = false
				if tokenOpts != nil {
					err := accessTokenRequest(tokenOpts)
					if err != nil {
						util.ExecuteScriptWithoutBlock(opts.RunAfterTokensErrParts, err.Error(), false)
					} else {
						util.ExecuteScriptWithoutBlock(opts.RunAfterTokensOkParts, "", opts.RunAfterFailExit)
					}
				} else {
					log.Print("token config does not exist - do not refresh tokens")
				}

				// if the opts required role certs is true then during startup we have
				// already fetched the role certs and updated our files accordingly
				// so we don't need to do it again. however, we'll reset the state
				// to false so that during the next run we'll fetch them again
				if !initialRoleCertSetup {
					_, failures := GetRoleCertificates(ztsUrl, opts)
					if len(failures) != 0 {
						util.ExecuteScriptWithoutBlock(opts.RunAfterCertsErrParts, strings.Join(failures, ","), false)
					}
					util.ExecuteScriptWithoutBlock(opts.RunAfterCertsOkParts, "", opts.RunAfterFailExit)
				}
				initialRoleCertSetup = false
				util.NotifySystemdReadyForCommand(cmd, "systemd-notify-all")

				if opts.SDSUdsPath != "" {
					certUpdates <- true
				}

				select {
				case <-stop:
					errors <- nil
					return
				case <-time.After(rotationInterval):
					break
				}
			}
		}()

		go func() {
			if opts.HttpPort != 0 {
				log.Printf("Starting HTTP health check server on port %d\n", opts.HttpPort)
				err := http.StartHttpServer(opts.HttpPort, stop)
				if err != nil {
					log.Printf("failed to start http server: %v\n", err)
					return
				}
			}
		}()

		go func() {
			if opts.SDSUdsPath != "" {
				err := sds.StartGrpcServer(opts, certUpdates)
				if err != nil {
					log.Printf("failed to start grpc/uds server: %v\n", err)
					close(stop)
					return
				}
			}
		}()

		go func() {
			signals := make(chan os.Signal, 2)
			signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
			sig := <-signals
			log.Printf("Received signal %v, stopping rotation\n", sig)
			close(stop)
		}()

		go func() {
			if tokenOpts == nil || tokenOpts.TokenRefresh == 0 {
				return
			}

			log.Printf("start refresh access-token task every [%s]", fmt.Sprint(tokenOpts.TokenRefresh))
			t2 := time.NewTicker(tokenOpts.TokenRefresh)
			defer t2.Stop()
			for {
				select {
				case <-t2.C:
					log.Printf("refreshing access-token...")
					err := accessTokenRequest(tokenOpts)
					if err != nil {
						util.ExecuteScriptWithoutBlock(opts.RunAfterTokensErrParts, err.Error(), false)
					} else {
						util.ExecuteScriptWithoutBlock(opts.RunAfterTokensOkParts, "", opts.RunAfterFailExit)
					}
				case <-stop:
					errors <- nil
					return
				}
			}
		}()

		err = <-errors
		if err != nil {
			log.Printf("%v\n", err)
		}
	}
}

func accessTokenRequest(tokenOpts *config.TokenOptions) error {
	// getExponentialBackoffToken will return a backoff config with first retry delay of 5s, and backoff retry
	// until params.tokenRefresh / 4
	getExponentialBackoffToken := func() *backoff.ExponentialBackOff {
		b := backoff.NewExponentialBackOff()
		b.InitialInterval = 5 * time.Second
		b.Multiplier = 2
		b.MaxElapsedTime = tokenOpts.TokenRefresh / 4
		return b
	}

	notifyOnAccessTokenErr := func(err error, backoffDelay time.Duration) {
		log.Printf("Failed to create/refresh access token: %s. Retrying in %s", err.Error(), backoffDelay)
	}

	accessTokenFunc := func() error {
		return fetchAccessToken(tokenOpts)
	}
	err := backoff.RetryNotify(accessTokenFunc, getExponentialBackoffToken(), notifyOnAccessTokenErr)

	if err != nil {
		log.Printf("access tokens errors: %v", err)
	}
	return err
}

func tokenOptions(opts *sc.Options, ztsUrl string) (*config.TokenOptions, error) {
	userAgent := fmt.Sprintf("%s-%s", opts.Provider, opts.InstanceId)
	tokenOpts, err := tokens.NewTokenOptions(opts, ztsUrl, userAgent)
	if err != nil {
		return nil, fmt.Errorf("processing access tokens: %s", err.Error())
	}
	if opts.StoreTokenOption != nil {
		tokenOpts.StoreOptions = config.StoreTokenOptions(*opts.StoreTokenOption)
	} else {
		tokenOpts.StoreOptions = config.AccessTokenProp
	}

	log.Printf("token options created successfully")
	return tokenOpts, nil
}

func fetchAccessToken(tokenOpts *config.TokenOptions) error {

	_, errs := tokens.Fetch(tokenOpts)
	otel.RecordAgentCommandResult("FetchAccessToken", len(errs) == 0)
	log.Printf("Fetch access token completed successfully with [%d] errors", len(errs))

	switch len(errs) {
	case 0:
		return nil
	case 1:
		return errs[0]
	default:
		var errsStr []string
		for _, er := range errs {
			errsStr = append(errsStr, er.Error())
		}
		return fmt.Errorf("%s", strings.Join(errsStr, ","))
	}
}

func shouldSkipRegister(opts *sc.Options) bool {
	if opts.EC2StartTime == nil {
		return false
	}
	duration := time.Since(*opts.EC2StartTime)
	//our server timeout is 30 mins = 1800 secs
	return duration.Seconds() > 1800
}

func serviceAlreadyRegistered(opts *sc.Options, svc sc.Service) bool {
	keyFile := util.GetSvcKeyFileName(opts.KeyDir, svc.KeyFilename, opts.Domain, svc.Name)
	certFile := util.GetSvcCertFileName(opts.CertDir, svc.CertFilename, opts.Domain, svc.Name)
	return util.FileExists(keyFile) && util.FileExists(certFile)
}

func shouldExitRightAway(failedRefreshCount int, opts *sc.Options) bool {
	// if the failed count already matches or exceeds our configured
	// value then we return right away
	if failedRefreshCount >= opts.FailCountForExit {
		return true
	}
	// if the count hasn't reached the limit, we will skip this
	// failure only if all the certificates that we're refreshing
	// are not going to expire before the next refresh happens
	for _, svc := range opts.Services {
		svcCertFile := util.GetSvcCertFileName(opts.CertDir, svc.CertFilename, opts.Domain, svc.Name)
		// if we're not able to parse/load the certificate file, we'll exit right away
		x509Cert, err := athenzutils.LoadX509Certificate(svcCertFile)
		if err != nil {
			return true
		}
		if x509Cert.NotAfter.Unix()-time.Now().Unix() < int64(opts.RefreshInterval*60) {
			return true
		}
	}
	return false
}
