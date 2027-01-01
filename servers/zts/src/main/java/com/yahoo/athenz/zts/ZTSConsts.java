/*
 * Copyright The Athenz Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.yahoo.athenz.zts;

/**
 * Contains constants shared by classes throughout the service.
 **/
public final class ZTSConsts {
    // System property names with defaults(where applicable)

    public static final String ZTS_PROP_USER_DOMAIN_ALIAS = "athenz.user_domain_alias";
    public static final String ZTS_PROP_HTTP_PORT         = "athenz.port";
    public static final String ZTS_PROP_HTTPS_PORT        = "athenz.tls_port";
    public static final String ZTS_PROP_OIDC_PORT         = "athenz.oidc_port";
    public static final String ZTS_PROP_STATUS_PORT       = "athenz.status_port";
    public static final String ZTS_PROP_METRIC_NAME       = "athenz.zts.metric_name";

    public static final String ZTS_PROP_ROOT_DIR = "athenz.zts.root_dir";
    public static final String ZTS_PROP_HOSTNAME = "athenz.zts.hostname";

    public static final String ZTS_PROP_KEYSTORE_PASSWORD                = "athenz.zts.ssl_key_store_password";
    public static final String ZTS_PROP_KEYSTORE_PASSWORD_APPNAME        = "athenz.zts.ssl_key_store_password_appname";
    public static final String ZTS_PROP_KEYSTORE_PASSWORD_KEYGROUPNAME   = "athenz.zts.ssl_key_store_password_keygroupname";
    public static final String ZTS_PROP_KEYMANAGER_PASSWORD              = "athenz.zts.ssl_key_manager_password";
    public static final String ZTS_PROP_KEYMANAGER_PASSWORD_APPNAME      = "athenz.zts.ssl_key_manager_password_appname";
    public static final String ZTS_PROP_KEYMANAGER_PASSWORD_KEYGROUPNAME = "athenz.zts.ssl_key_manager_password_keygroupname";
    public static final String ZTS_PROP_TRUSTSTORE_PASSWORD              = "athenz.zts.ssl_trust_store_password";
    public static final String ZTS_PROP_TRUSTSTORE_PASSWORD_APPNAME      = "athenz.zts.ssl_trust_store_password_appname";
    public static final String ZTS_PROP_TRUSTSTORE_PASSWORD_KEYGROUPNAME = "athenz.zts.ssl_trust_store_password_keygroupname";

    public static final String ZTS_PROP_KEYSTORE_PATH          = "athenz.zts.ssl_key_store";
    public static final String ZTS_PROP_KEYSTORE_TYPE          = "athenz.zts.ssl_key_store_type";
    public static final String ZTS_PROP_TRUSTSTORE_PATH        = "athenz.zts.ssl_trust_store";
    public static final String ZTS_PROP_TRUSTSTORE_TYPE        = "athenz.zts.ssl_trust_store_type";
    public static final String ZTS_PROP_EXCLUDED_CIPHER_SUITES = "athenz.zts.ssl_excluded_cipher_suites";
    public static final String ZTS_PROP_EXCLUDED_PROTOCOLS     = "athenz.zts.ssl_excluded_protocols";
    public static final String ZTS_PROP_WANT_CLIENT_CERT       = "athenz.zts.want_client_cert";
    public static final String ZTS_PROP_AUTHORITY_CLASSES      = "athenz.zts.authority_classes";
    public static final String ZTS_PROP_CHANGE_LOG_STORE_DIR   = "athenz.zts.change_log_store_dir";
    public static final String ZTS_PROP_NOAUTH_URI_LIST        = "athenz.zts.no_auth_uri_list";
    public static final String ZTS_PROP_ROLE_COMPLETE_FLAG     = "athenz.zts.role_complete_flag";
    public static final String ZTS_PROP_READ_ONLY_MODE         = "athenz.zts.read_only_mode";
    public static final String ZTS_PROP_HEALTH_CHECK_PATH      = "athenz.zts.health_check_path";
    public static final String ZTS_PROP_SERVER_REGION          = "athenz.zts.server_region";
    public static final String ZTS_PROP_SKIP_ERROR_METRICS     = "athenz.zts.skip_error_metrics";

    public static final String ZTS_PROP_AWS_CREDS_CACHE_TIMEOUT             = "athenz.zts.aws_creds_cache_timeout";
    public static final String ZTS_PROP_AWS_CREDS_INVALID_CACHE_TIMEOUT     = "athenz.zts.aws_creds_invalid_cache_timeout";
    public static final String ZTS_PROP_AWS_CREDS_INVALID_CACHE_ALL_ERRORS  = "athenz.zts.aws_creds_invalid_cache_all_errors";
    public static final String ZTS_PROP_AWS_ENABLED                         = "athenz.zts.aws_enabled";
    public static final String ZTS_PROP_AWS_CREDS_UPDATE_TIMEOUT            = "athenz.zts.aws_creds_update_timeout";

    public static final String ZTS_PROP_CERT_REFRESH_IP_FNAME  = "athenz.zts.cert_refresh_ip_fname";
    public static final String ZTS_PROP_CERT_ALLOWED_O_VALUES  = "athenz.zts.cert_allowed_o_values";
    public static final String ZTS_PROP_CERT_ALLOWED_OU_VALUES = "athenz.zts.cert_allowed_ou_values";
    public static final String ZTS_PROP_INSTANCE_CERT_IP_FNAME = "athenz.zts.instance_cert_ip_fname";
    public static final String ZTS_PROP_CERT_BUNDLES_FNAME     = "athenz.zts.cert_authority_bundles_fname";

    public static final String ZTS_PROP_OAUTH_ISSUER           = "athenz.zts.oauth_issuer";
    public static final String ZTS_PROP_OAUTH_OPENID_SCOPE     = "athenz.zts.oauth_openid_scope";
    public static final String ZTS_PROP_OPENID_ISSUER          = "athenz.zts.openid_issuer";
    public static final String ZTS_PROP_OIDC_PORT_ISSUER       = "athenz.zts.oidc_port_issuer";
    public static final String ZTS_PROP_REDIRECT_URI_SUFFIX    = "athenz.zts.redirect_uri_suffix";
    public static final String ZTS_PROP_SCOPE_ROLE_WOUT_DOMAIN = "athenz.zts.oauth_scope_role_without_domain";
    public static final String ZTS_PROP_PROVIDER_CONFIG_FILE   = "athenz.zts.oauth_provider_config_file";
    public static final String ZTS_PROP_HOST_ISSUER_MAPPING_FILE = "athenz.zts.host_issuer_mapping_file";

    public static final String ZTS_PROP_CERTSIGN_BASE_URI            = "athenz.zts.certsign_base_uri";
    public static final String ZTS_PROP_CERTSIGN_REQUEST_TIMEOUT     = "athenz.zts.certsign_request_timeout";
    public static final String ZTS_PROP_CERTSIGN_CONNECT_TIMEOUT     = "athenz.zts.certsign_connect_timeout";
    public static final String ZTS_PROP_CERTSIGN_RETRY_COUNT         = "athenz.zts.certsign_retry_count";
    public static final String ZTS_PROP_CERTSIGN_MAX_EXPIRY_TIME     = "athenz.zts.certsign_max_expiry_time";
    public static final String ZTS_PROP_CERTSIGN_PROVIDER_KEYS_FNAME = "athenz.zts.certsign_provider_keys_fname";
    public static final String ZTS_PROP_CERTSIGN_RETRY_CONN_ONLY     = "athenz.zts.certsign_retry_conn_failures_only";
    public static final String ZTS_PROP_CERTSIGN_CONN_MAX_PER_ROUTE  = "athenz.zts.certsign_conn_max_per_route";
    public static final String ZTS_PROP_CERTSIGN_CONN_MAX_TOTAL      = "athenz.zts.certsign_conn_max_total";
    public static final String ZTS_PROP_CERTSIGN_CONN_TIME_TO_LIVE   = "athenz.zts.certsign_conn_time_to_live";
    public static final String ZTS_PROP_CERTSIGN_HANDSHAKE_TIMEOUT   = "athenz.zts.certsign_handshake_timeout";

    public static final String ZTS_PROP_LEAST_PRIVILEGE_PRINCIPLE  = "athenz.zts.least_privilege_principle";
    public static final String ZTS_PROP_LOG_UNREQUESTED_ROLES      = "athenz.zts.log_unrequested_roles";
    public static final String ZTS_PROP_ROLE_TOKEN_MAX_TIMEOUT     = "athenz.zts.role_token_max_timeout";
    public static final String ZTS_PROP_ROLE_TOKEN_DEFAULT_TIMEOUT = "athenz.zts.role_token_default_timeout";
    public static final String ZTS_PROP_ID_TOKEN_MAX_TIMEOUT       = "athenz.zts.id_token_max_timeout";
    public static final String ZTS_PROP_ID_TOKEN_DEFAULT_TIMEOUT   = "athenz.zts.id_token_default_timeout";
    public static final String ZTS_PROP_ID_TOKEN_MAX_DOMAINS       = "athenz.zts.id_token_max_domains";
    public static final String ZTS_PROP_ACCESS_TOKEN_MAX_DOMAINS   = "athenz.zts.access_token_max_domains";
    public static final String ZTS_PROD_ID_TOKEN_ALLOWED_ROLES     = "athenz.zts.id_token_allowed_roles";
    public static final String ZTS_PROP_SIGNED_POLICY_TIMEOUT      = "athenz.zts.signed_policy_timeout";
    public static final String ZTS_PROP_AUTHORIZED_PROXY_USERS     = "athenz.zts.authorized_proxy_users";
    public static final String ZTS_PROP_SECURE_REQUESTS_ONLY       = "athenz.zts.secure_requests_only";
    public static final String ZTS_PROP_STATUS_CERT_SIGNER         = "athenz.zts.status_cert_signer";
    public static final String ZTS_PROP_INTROSPECT_SUPPORT_ENABLED = "athenz.zts.introspect_support_enabled";

    public static final String ZTS_PROP_DPOP_ENABLED               = "athenz.zts.dpop_enabled";
    public static final String ZTS_PROP_DPOP_SIGNING_ALGORITHMS    = "athenz.zts.dpop_signing_algorithms";
    public static final String ZTS_PROP_DPOP_PROOF_MAX_AGE         = "athenz.zts.dpop_proof_max_age";
    public static final String ZTS_PROP_DPOP_PROOF_CLOCK_SKEW      = "athenz.zts.dpop_proof_clock_skew";
    public static final String ZTS_PROP_DPOP_ALLOWED_HTU           = "athenz.zts.dpop_allowed_htu";
    public static final String ZTS_PROP_DPOP_HTU_MATCH_REQUEST_HOST = "athenz.zts.dpop_htu_match_request_host";
    public static final String ZTS_PROP_DPOP_REQUIRE_CERT_KEY_MATCH = "athenz.zts.dpop_require_cert_key_match";
    public static final String ZTS_PROP_DPOP_MAX_PROOF_SIZE        = "athenz.zts.dpop_max_proof_size";
    public static final String ZTS_PROP_DPOP_MIN_RSA_KEY_SIZE      = "athenz.zts.dpop_min_rsa_key_size";
    public static final String ZTS_PROP_USER_CERT_MAX_TIMEOUT      = "athenz.zts.user_cert_max_timeout";
    public static final String ZTS_PROP_USER_CERT_DEFAULT_TIMEOUT  = "athenz.zts.user_cert_default_timeout";
    public static final String ZTS_PROP_USER_CERT_PROVIDER         = "athenz.zts.user_cert_provider";
    public static final String ZTS_PROP_EXTERNAL_MEMBER_CERT_MAX_TIMEOUT =
            "athenz.zts.external_member_cert_max_timeout";
    public static final String ZTS_PROP_EXTERNAL_MEMBER_CERT_DEFAULT_TIMEOUT =
            "athenz.zts.external_member_cert_default_timeout";
    public static final String ZTS_PROP_EXTERNAL_MEMBER_CERT_PROVIDER =
            "athenz.zts.external_member_cert_provider";

    public static final String ZTS_PROP_SVC_CERT_SIGNER_KEY_ID_LIST  = "athenz.zts.svc_cert_signer_key_id_list";
    public static final String ZTS_PROP_SSH_CERT_SIGNER_KEY_ID_LIST  = "athenz.zts.ssh_cert_signer_key_id_list";
    public static final String ZTS_PROP_USER_CERT_SIGNER_KEY_ID_LIST = "athenz.zts.user_cert_signer_key_id_list";
    public static final String ZTS_PROP_USER_IDENTITY_TIMEOUT_REFRESH_INTERVAL = "athenz.zts.user_identity_timeout_refresh_interval";

    public static final String ZTS_PROP_JAG_TOKEN_USER_MAX_TIMEOUT    = "athenz.zts.jag_token_user_max_timeout";
    public static final String ZTS_PROP_JAG_TOKEN_SERVICE_MAX_TIMEOUT = "athenz.zts.jag_token_service_max_timeout";

    public static final String ZTS_PROP_SELF_SIGNER_PRIVATE_KEY_FNAME    = "athenz.zts.self_signer_private_key_fname";
    public static final String ZTS_PROP_SELF_SIGNER_PRIVATE_KEY_PASSWORD = "athenz.zts.self_signer_private_key_password";
    public static final String ZTS_PROP_SELF_SIGNER_CERT_DN              = "athenz.zts.self_signer_cert_dn";
    public static final String ZTS_PROP_CERT_REFRESH_RESET_TIME          = "athenz.zts.cert_refresh_reset_time";
    public static final String ZTS_PROP_CERT_REQUEST_VERIFY_IP           = "athenz.zts.cert_request_verify_ip";
    public static final String ZTS_PROP_CERT_REQUEST_VERIFY_SUBJECT_OU   = "athenz.zts.cert_request_verify_subject_ou";
    public static final String ZTS_PROP_CERT_REQUEST_TOKEN_TYPE_JWT      = "athenz.zts.cert_request_token_type_jwt";

    public static final String ZTS_PROP_CERT_DNS_SUFFIX      = "athenz.zts.cert_dns_suffix";
    public static final String ZTS_PROP_CERT_FILE_STORE_PATH = "athenz.zts.cert_file_store_path";
    public static final String ZTS_PROP_CERT_FILE_STORE_NAME = "athenz.zts.cert_file_store_name";

    public static final String ZTS_PROP_SSH_FILE_STORE_PATH  = "athenz.zts.ssh_file_store_path";
    public static final String ZTS_PROP_SSH_FILE_STORE_NAME  = "athenz.zts.ssh_file_store_name";
    public static final String ZTS_PROP_SSH_CERT_VALIDATE_IP = "athenz.zts.ssh_cert_validate_ip";

    public static final String ZTS_PROP_WORKLOAD_JDBC_STORE               = "athenz.zts.workload_jdbc_store";
    public static final String ZTS_PROP_WORKLOAD_JDBC_USER                = "athenz.zts.workload_jdbc_user";
    public static final String ZTS_PROP_WORKLOAD_JDBC_PASSWORD            = "athenz.zts.workload_jdbc_password";
    public static final String ZTS_PROP_WORKLOAD_JDBC_APP_NAME            = "athenz.zts.workload_jdbc_app_name";
    public static final String ZTS_PROP_WORKLOAD_JDBC_KEYGROUP_NAME       = "athenz.zts.workload_jdbc_keygroup_name";
    public static final String ZTS_PROP_WORKLOAD_JDBC_USE_SSL             = "athenz.zts.workload_jdbc_use_ssl";
    public static final String ZTS_PROP_WORKLOAD_JDBC_VERIFY_SERVER_CERT  = "athenz.zts.workload_jdbc_verify_server_certificate";
    public static final String ZTS_PROP_WORKLOAD_FILE_STORE_PATH          = "athenz.zts.workload_file_store_path";
    public static final String ZTS_PROP_WORKLOAD_FILE_STORE_NAME          = "athenz.zts.workload_file_store_name";
    public static final String ZTS_PROP_WORKLOAD_OP_TIMEOUT               = "athenz.zts.workload_op_timeout";
    public static final String ZTS_PROP_WORKLOAD_ENABLE_STORE_FEATURE     = "athenz.zts.workload_enable_store_feature";
    public static final String ZTS_PROP_SYSTEM_AUTHZ_DETAILS_PATH         = "athenz.zts.system_authz_details_path";
    public static final String ZTS_PROP_SERVICE_CERT_DEFAULT_EXPIRY_MINS  = "athenz.zts.service_cert_default_expiry_mins";

    public static final String ZTS_PROP_PROVIDER_ENDPOINTS           = "athenz.zts.provider_endpoints";
    public static final String ZTS_PROP_INSTANCE_NTOKEN_TIMEOUT      = "athenz.zts.instance_token_timeout";
    public static final String ZTS_PROP_X509_CA_CERT_FNAME           = "athenz.zts.x509_ca_cert_fname";
    public static final String ZTS_PROP_X509_CA_CERT_KEYID_FNAME     = "athenz.zts.x509_ca_cert_keyid_fname";
    public static final String ZTS_PROP_SSH_HOST_CA_CERT_FNAME       = "athenz.zts.ssh_host_ca_cert_fname";
    public static final String ZTS_PROP_SSH_HOST_CA_CERT_KEYID_FNAME = "athenz.zts.ssh_host_ca_cert_keyid_fname";
    public static final String ZTS_PROP_SSH_USER_CA_CERT_FNAME       = "athenz.zts.ssh_user_ca_cert_fname";
    public static final String ZTS_PROP_SSH_USER_CA_CERT_KEYID_FNAME = "athenz.zts.ssh_user_ca_cert_keyid_fname";
    public static final String ZTS_PROP_RESP_X509_SIGNER_CERTS       = "athenz.zts.resp_x509_signer_certs";
    public static final String ZTS_PROP_RESP_SSH_SIGNER_CERTS        = "athenz.zts.resp_ssh_signer_certs";
    public static final String ZTS_PROP_CERT_RECORD_CLEANER_LIMIT    = "athenz.zts.cert_record_cleaner_limit";
    public static final String ZTS_PROP_CERT_RECORD_CLEANER_DURATION = "athenz.zts.cert_record_cleaner_duration";
    public static final String ZTS_PROP_CERT_RECORD_CLEANER_TIMEUNIT = "athenz.zts.cert_record_cleaner_timeunit";

    public static final String ZTS_PROP_SVC_CREDS_KEY_GROUP = "athenz.zts.svc_creds_key_group";
    public static final String ZTS_PROP_SVC_CREDS_KEY_NAME  = "athenz.zts.svc_creds_key_name";
    public static final String ZTS_PROP_SVC_CREDS_ENCRYPTION_ALGORITHM = "athenz.zts.svc_creds_encryption_algorithm";

    public static final String DB_PROP_USER               = "user";
    public static final String DB_PROP_PASSWORD           = "password";
    public static final String DB_PROP_USE_SSL            = "useSSL";
    public static final String DB_PROP_VERIFY_SERVER_CERT = "verifyServerCertificate";

    public static final String ZTS_SERVICE           = "zts";
    public static final String ZTS_VALUE_TRUE        = "true";
    public static final String ZTS_UNKNOWN_DOMAIN    = "unknown_domain";

    public static final int ZTS_HTTPS_PORT_DEFAULT   = 4443;
    public static final int ZTS_HTTP_PORT_DEFAULT    = 4080;

    public static final String ATHENZ_USER_DOMAIN    = "user";
    public static final String ATHENZ_ROOT_DIR       = "/home/athenz";

    public static final String ZTS_SSH_HOST = "host";
    public static final String ZTS_SSH_USER = "user";
    public static final String ZTS_SSH_TYPE = "certtype";

    public static final String ZTS_CERT_DNS_SUFFIX   = ".athenz.cloud";

    public static final String ZTS_CERT_INSTANCE_ID_DNS  = ".instanceid.athenz.";
    public static final String ZTS_CERT_HOSTNAME_URI     = "athenz://hostname/";
    public static final String ZTS_CERT_PRINCIPAL_URI    = "athenz://principal/";
    public static final String ZTS_CERT_SPIFFE_URI       = "spiffe://";
    public static final String ZTS_CERT_PROXY_USER_URI   = "athenz://proxyuser/";
    public static final String ZTS_CERT_INSTANCE_ID_URI  = "athenz://instanceid/";

    public static final String RSA   = "RSA";
    public static final String EC    = "EC";
    public static final String ECDSA = "ECDSA";
    public static final String JSON  = "json";

    public static final String ZTS_PROP_METRIC_FACTORY_CLASS             = "athenz.zts.metric_factory_class";
    public static final String ZTS_PROP_CERT_SIGNER_FACTORY_CLASS        = "athenz.zts.cert_signer_factory_class";
    public static final String ZTS_PROP_JAVA_CRYPKI_FACTORY_CLASS        = "athenz.zts.java_crypki_factory_class";
    public static final String ZTS_PROP_SSH_SIGNER_FACTORY_CLASS         = "athenz.zts.ssh_signer_factory_class";
    public static final String ZTS_PROP_AUDIT_LOGGER_FACTORY_CLASS       = "athenz.zts.audit_logger_factory_class";
    public static final String ZTS_PROP_CHANGE_LOG_STORE_FACTORY_CLASS   = "athenz.zts.change_log_store_factory_class";
    public static final String ZTS_PROP_PRIVATE_KEY_STORE_FACTORY_CLASS  = "athenz.zts.private_key_store_factory_class";
    public static final String ZTS_PROP_CERT_RECORD_STORE_FACTORY_CLASS  = "athenz.zts.cert_record_store_factory_class";
    public static final String ZTS_PROP_HOSTNAME_RESOLVER_FACTORY_CLASS  = "athenz.zts.hostname_resolver_factory_class";
    public static final String ZTS_PROP_SELF_IDENTITY_STORE_FACTORY_CLASS = "athenz.zts.self_identity_store_factory_class";
    public static final String ZTS_PROP_SELF_IDENTITY_CERT_EXPIRY_MINS    = "athenz.zts.self_identity.cert_expiry_mins";
    public static final String ZTS_PROP_SELF_IDENTITY_KEY_ALGORITHM       = "athenz.zts.self_identity.key_algorithm";
    public static final String ZTS_PROP_SELF_IDENTITY_REFRESH_INTERVAL_MINS = "athenz.zts.self_identity.refresh_interval_mins";
    public static final String ZTS_PROP_SPIFFE_TRUST_DOMAIN               = "athenz.zts.spiffe_trust_domain";
    public static final String ZTS_PROP_SELF_IDENTITY_SPIFFE_URI_FORMAT    = "athenz.zts.self_identity.spiffe_uri_format";
    public static final String ZTS_PROP_SSH_RECORD_STORE_FACTORY_CLASS   = "athenz.zts.ssh_record_store_factory_class";
    public static final String ZTS_PROP_VALIDATE_SERVICE_SKIP_DOMAINS    = "athenz.zts.validate_service_skip_domains";
    public static final String ZTS_PROP_MAX_AUTHZ_DETAILS_LENGTH         = "athenz.zts.max_authz_details_length";
    public static final String ZTS_PROP_ROLE_BASED_AUTHZ_SUPPORT         = "athenz.zts.role_based_authz_support";
    public static final String ZTS_PROP_AUTHZ_CASE_SENSITIVE_MODE        = "athenz.zts.authz_case_sensitive_mode";
    public static final String ZTS_PROP_VALIDATE_ROLE_CERT_DNS_NAMES     = "athenz.zts.validate_role_cert_dns_names";
    public static final String ZTS_PROP_VALIDATE_CERT_URI_SCHEMES        = "athenz.zts.validate_cert_uri_schemes";

    public static final String ZTS_PROP_VALIDATE_SERVICE_IDENTITY             = "athenz.zts.validate_service_identity";
    public static final String ZTS_PROP_VALIDATE_USER_AUTHORITY_PRINCIPALS    = "athenz.zts.validate_user_authority_principals";
    public static final String ZTS_PROP_WORKLOAD_RECORD_STORE_FACTORY_CLASS   = "athenz.zts.workload_record_store_factory_class";

    public static final String ZTS_CHANGE_LOG_STORE_FACTORY_CLASS  = "com.yahoo.athenz.common.server.store.impl.ZMSFileChangeLogStoreFactory";
    public static final String ZTS_PKEY_STORE_FACTORY_CLASS        = "com.yahoo.athenz.auth.impl.FilePrivateKeyStoreFactory";
    public static final String ZTS_CERT_SIGNER_FACTORY_CLASS       = "com.yahoo.athenz.zts.cert.impl.crypki.HttpCertSignerFactory";
    public static final String ZTS_AUDIT_LOGGER_FACTORY_CLASS      = "com.yahoo.athenz.common.server.log.impl.DefaultAuditLoggerFactory";
    public static final String ZTS_PRINCIPAL_AUTHORITY_CLASS       = "com.yahoo.athenz.auth.impl.PrincipalAuthority";
    public static final String ZTS_CERT_RECORD_STORE_FACTORY_CLASS = "com.yahoo.athenz.zts.cert.impl.FileCertRecordStoreFactory";

    public static final String ZTS_PROP_NOTIFICATION_CERT_FAIL_PROVIDER_LIST            = "athenz.zts.notification_cert_fail_provider_list";
    public static final String ZTS_PROP_NOTIFICATION_CERT_FAIL_IGNORED_SERVICES_LIST    = "athenz.zts.notification_cert_fail_ignored_services_list";
    public static final String ZTS_PROP_ATHENZ_GUIDE                                    = "athenz.zts.notification_cert_fail_athenz_guide";

    public static final String ZTS_PROP_NOTIFICATION_API_HOSTNAME  = "athenz.zts.notification_api_hostname";
    public static final String ZTS_PROP_JWK_UPDATE_INTERVAL_HOURS  = "athenz.zts.jwk_update_interval_hours";
    public static final String ZTS_PROP_JWK_CURVE_RFC_SUPPORT_ONLY = "athenz.zts.jwk_curve_rfc_support_only";
    public static final String ZTS_PROP_JWK_SOURCE                 = "athenz.zts.jwk_source";
    public static final String ZTS_JWK_SOURCE_ATHENZ_CONF          = "athenz_conf";
    public static final String ZTS_JWK_SOURCE_SYS_AUTH             = "sys_auth";
    public static final String ZTS_PROP_SIGNING_EC_KEY_ID          = "athenz.zts.signing_ec_key_id";
    public static final String ZTS_PROP_SIGNING_RSA_KEY_ID         = "athenz.zts.signing_rsa_key_id";
    public static final String ZTS_PROP_SIGNING_KEY_CHECK_INTERVAL = "athenz.zts.signing_key_check_interval_secs";
    public static final String ZTS_JSON_PARSER_ERROR_RESPONSE = "{\"code\":400,\"message\":\"Invalid Object: checkout https://github.com/AthenZ/athenz/tree/master/core/zts/src/main/rdl for object defintions\"}";

    public static final String ZTS_PROP_STATUS_CHECKER_FACTORY_CLASS = "athenz.zts.status_checker_factory_class";
    public static final String ZTS_PROP_USER_AUTHORITY_CLASS = "athenz.zts.user_authority_class";
    public static final String ZTS_PROP_CERT_DATA_VALIDATOR_FACTORY_CLASS = "athenz.zts.cert_data_validator_factory_class";
    public static final String ZTS_PROP_CERT_EMAIL_VALIDATOR_FACTORY_CLASS = "athenz.zts.cert_email_validator_factory_class";
    public static final String ZTS_CERT_EMAIL_VALIDATOR_FACTORY_CLASS_DEFAULT = "com.yahoo.athenz.common.server.cert.impl.DefaultX509CertEmailValidatorFactory";

    // tag values used by zts server
    public static final String ZTS_ISSUE_ROLE_CERT_TAG = "zts.IssueRoleCerts";
    public static final String ZTS_ROLE_CERT_USE_DOMAIN_SIGNER_KEY_ID_TAG = "zts.RoleCertUseDomainSignerKeyId";
    public static final String ZTS_USER_CERT_TIMEOUT_TAG = "zts.UserCertTimeout";
    public static final String ZTS_USER_TOKEN_TIMEOUT_TAG = "zts.UserTokenTimeout";
    public static final String ZTS_USER_CERT_SIGNER_KEY_ID_TAG = "zts.UserCertSignerKeyId";

    public static final String ZTS_PROP_CERT_PRIORITY_MIN_PERCENT_LOW_PRIORITY     = "athenz.zts.cert_priority_min_percent_low_priority";
    public static final String ZTS_CERT_PRIORITY_MIN_PERCENT_LOW_PRIORITY_DEFAULT  = "75";
    public static final String ZTS_PROP_CERT_PRIORITY_MAX_PERCENT_HIGH_PRIORITY    = "athenz.zts.cert_priority_max_percent_high_priority";
    public static final String ZTS_CERT_PRIORITY_MAX_PERCENT_HIGH_PRIORITY_DEFAULT = "25";
    public static final String ZTS_PROP_PRINCIPAL_IDENTITY_ISSUER_MAP_FNAME        = "athenz.zts.principal_identity_issuer_map_fname";

    public static final String ZTS_OPENID_RESPONSE_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:";
    public static final String ZTS_OPENID_RESPONSE_AT_ONLY    = "token";
    public static final String ZTS_OPENID_RESPONSE_IT_ONLY    = "id_token";
    public static final String ZTS_OPENID_RESPONSE_BOTH_IT_AT = "id_token token";
    public static final String ZTS_OPENID_SUBJECT_TYPE_PUBLIC = "public";

    public static final String ZTS_PROP_JSON_MAX_NESTING_DEPTH = "athenz.zts.json_max_nesting_depth";
    public static final String ZTS_PROP_JSON_MAX_NUMBER_LENGTH = "athenz.zts.json_max_number_length";
    public static final String ZTS_PROP_JSON_MAX_STRING_LENGTH = "athenz.zts.json_max_string_length";

    public static final String ZTS_PROP_KEY_ALGO_JSON_WEB_OBJECTS    = "athenz.zts.key_algo_json_web_objects";
    public static final String ZTS_PROP_KEY_ALGO_PROPRIETARY_OBJECTS = "athenz.zts.key_algo_proprietary_objects";
    public static final String ZTS_PROP_KEY_ALGO_PLUGINS             = "athenz.zts.key_algo_plugins";
    public static final String ZTS_PROP_KEY_ALGO_INSTANCE_PROVIDERS  = "athenz.zts.key_algo_instance_providers";

    public static final String ZTS_PROP_GCP_WORKLOAD_POOL_NAME     = "athenz.zts.gcp_workload_pool_name";
    public static final String ZTS_PROP_GCP_WORKLOAD_PROVIDER_NAME = "athenz.zts.gcp_workload_provider_name";

    public static final String ZTS_PROP_EXTERNAL_CREDS_PROVIDERS = "athenz.zts.external_creds_providers";
    public static final String ZTS_EXTERNAL_CREDS_PROVIDER_GCP   = "gcp";
    public static final String ZTS_EXTERNAL_CREDS_PROVIDER_AWS   = "aws";
    public static final String ZTS_EXTERNAL_CREDS_PROVIDER_AZURE = "azure";
    public static final String ZTS_PROP_EXTERNAL_MEMBER_CERT_ALLOWED_DOMAINS = "athenz.zts.external_member_cert_allowed_domains";
    public static final String ZTS_PROP_EXTERNAL_MEMBER_CERT_SIGNER_KEY_ID_LIST = "athenz.zts.external_member_cert_signer_key_id_list";

    public static final String ZTS_EXTERNAL_ATTR_ROLE_NAME     = "athenzRoleName";
    public static final String ZTS_EXTERNAL_ATTR_SCOPE         = "athenzScope";
    public static final String ZTS_EXTERNAL_ATTR_FULL_ARN      = "athenzFullArn";
    public static final String ZTS_EXTERNAL_ATTR_ISSUER_OPTION = "athenzIssuerOption";
    public static final String ZTS_EXTERNAL_ATTR_ALL_SCOPE_PRESENT = "athenzAllScopePresent";

    public static final String ZTS_ISSUER_TYPE_OPENID    = "openid";
    public static final String ZTS_ISSUER_TYPE_OIDC_PORT = "oidc_port";

    public static final String ZTS_ACTION_JAG_EXCHANGE          = "zts.jag_exchange";
    public static final String ZTS_ACTION_ID_TOKEN_EXCHANGE     = "zts.id_token_exchange";
    public static final String ZTS_ACTION_TOKEN_SOURCE_EXCHANGE = "zts.token_source_exchange";
    public static final String ZTS_ACTION_TOKEN_TARGET_EXCHANGE = "zts.token_target_exchange";
    public static final String ZTS_ACTION_GET_BUNDLE            = "zts.getbundle";

    public static final String OAUTH_TOKEN_TYPE_JAG    = "urn:ietf:params:oauth:token-type:id-jag";
    public static final String OAUTH_TOKEN_TYPE_ID     = "urn:ietf:params:oauth:token-type:id_token";
    public static final String OAUTH_TOKEN_TYPE_ACCESS = "urn:ietf:params:oauth:token-type:access_token";
    public static final String OAUTH_TOKEN_TYPE_JWT    = "urn:ietf:params:oauth:token-type:jwt";

    // policy bundle settings

    public static final String ZTS_PROP_BUNDLE_ENABLED         = "athenz.zts.bundle_enabled";
    public static final String ZTS_PROP_BUNDLE_SIGNING_ENABLED = "athenz.zts.bundle_signing_enabled";
    public static final String ZTS_PROP_BUNDLE_INCLUDE_JWKS    = "athenz.zts.bundle_include_jwks";
    public static final String ZTS_PROP_BUNDLE_CACHE_SIZE      = "athenz.zts.bundle_cache_size";

    public static final String MEDIA_TYPE_GZIP = "application/gzip";
}
