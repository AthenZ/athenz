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
package com.yahoo.athenz.crypki.ssh;

/**
 * Property names and defaults of the in-process SSH certificate signer. None
 * of these are read unless one of the Crypki SSH signer factories is configured
 * in {@code athenz.zts.ssh_signer_factory_class}.
 */
public final class SSHConsts {

    public static final String PROP_KEY_MAP_PATH             = "athenz.crypki.ssh.key_map_path";
    public static final String PROP_USER_CERT_EXPIRY_MINS    = "athenz.crypki.ssh.user_cert_expiry_mins";
    public static final String PROP_HOST_CERT_EXPIRY_MINS    = "athenz.crypki.ssh.host_cert_expiry_mins";
    public static final String PROP_HOST_KEY_ID_SUFFIX       = "athenz.crypki.ssh.host_key_id_suffix";
    public static final String PROP_USER_KEY_ID_HW_KEY       = "athenz.crypki.ssh.user_key_id_hw_key";
    public static final String PROP_AUTHZ_RESOURCE_PREFIX    = "athenz.crypki.ssh.authz_resource_prefix";
    public static final String PROP_USER_AUTHZ_DOMAIN        = "athenz.crypki.ssh.user_authz_domain";
    public static final String PROP_REQUEST_AUTHORIZER_CLASS = "athenz.crypki.ssh.request_authorizer_class";

    public static final int DEFAULT_USER_CERT_EXPIRY_MINS = 12 * 60;
    public static final int DEFAULT_HOST_CERT_EXPIRY_MINS = 7 * 24 * 60;
    public static final String DEFAULT_AUTHZ_RESOURCE_PREFIX = "aws.";

    public static final String CERT_TYPE_USER = "user";
    public static final String CERT_TYPE_HOST = "host";

    private SSHConsts() {
    }
}
