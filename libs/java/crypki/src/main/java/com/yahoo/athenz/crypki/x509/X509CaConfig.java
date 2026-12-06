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
package com.yahoo.athenz.crypki.x509;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.MapperFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.yahoo.athenz.crypki.CrypkiException;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * CA certificate configuration, the JSON subset of Go crypki's
 * {@code crypki.CAConfig} that a JCE-based generator uses. Field names
 * match the Go JSON keys (matched case-insensitively, as Go does).
 * Fields this generator does not use are rejected rather than ignored.
 */
public class X509CaConfig {

    static final String DEFAULT_COUNTRY = "ZZ";
    static final String DEFAULT_ORGANIZATION = "CompanyName";
    static final String DEFAULT_ORGANIZATIONAL_UNIT = "OrganizationUnitName";
    static final String DEFAULT_COMMON_NAME = "www.example.com";
    static final long DEFAULT_VALIDITY_PERIOD = 730L * 24 * 3600;
    static final String DEFAULT_SUBJECT_KEY_ID = "hash:sha1";

    @JsonProperty("Country")
    private String country;
    @JsonProperty("State")
    private String state;
    @JsonProperty("Locality")
    private String locality;
    @JsonProperty("Organization")
    private String organization;
    @JsonProperty("OrganizationalUnit")
    private String organizationalUnit;
    @JsonProperty("CommonName")
    private String commonName;
    @JsonProperty("ValidityPeriod")
    private long validityPeriod;
    @JsonProperty("SubjectKeyId")
    private String subjectKeyId;
    @JsonProperty("SignatureAlgo")
    private int signatureAlgo;
    @JsonProperty("KeyLabel")
    private String keyLabel;
    @JsonProperty("UserPinPath")
    private String userPinPath;

    public static X509CaConfig load(Path path) {
        try {
            return JsonMapper.builder()
                    .enable(MapperFeature.ACCEPT_CASE_INSENSITIVE_PROPERTIES)
                    .build()
                    .readValue(Files.readAllBytes(path), X509CaConfig.class);
        } catch (Exception ex) {
            throw new CrypkiException("Unable to load CA config " + path + ": " + ex.getMessage(), ex);
        }
    }

    /**
     * Mirrors Go {@code CAConfig.LoadDefaults}.
     */
    public X509CaConfig loadDefaults() {
        if (isEmpty(country)) {
            country = DEFAULT_COUNTRY;
        }
        if (isEmpty(organization)) {
            organization = DEFAULT_ORGANIZATION;
        }
        if (isEmpty(organizationalUnit)) {
            organizationalUnit = DEFAULT_ORGANIZATIONAL_UNIT;
        }
        if (isEmpty(commonName)) {
            commonName = DEFAULT_COMMON_NAME;
        }
        if (validityPeriod <= 0) {
            validityPeriod = DEFAULT_VALIDITY_PERIOD;
        }
        if (isEmpty(subjectKeyId)) {
            subjectKeyId = DEFAULT_SUBJECT_KEY_ID;
        }
        return this;
    }

    private static boolean isEmpty(String value) {
        return value == null || value.isEmpty();
    }

    public String getCountry() {
        return country;
    }

    public X509CaConfig setCountry(String country) {
        this.country = country;
        return this;
    }

    public String getState() {
        return state;
    }

    public X509CaConfig setState(String state) {
        this.state = state;
        return this;
    }

    public String getLocality() {
        return locality;
    }

    public X509CaConfig setLocality(String locality) {
        this.locality = locality;
        return this;
    }

    public String getOrganization() {
        return organization;
    }

    public X509CaConfig setOrganization(String organization) {
        this.organization = organization;
        return this;
    }

    public String getOrganizationalUnit() {
        return organizationalUnit;
    }

    public X509CaConfig setOrganizationalUnit(String organizationalUnit) {
        this.organizationalUnit = organizationalUnit;
        return this;
    }

    public String getCommonName() {
        return commonName;
    }

    public X509CaConfig setCommonName(String commonName) {
        this.commonName = commonName;
        return this;
    }

    public long getValidityPeriod() {
        return validityPeriod;
    }

    public X509CaConfig setValidityPeriod(long validityPeriod) {
        this.validityPeriod = validityPeriod;
        return this;
    }

    public String getSubjectKeyId() {
        return subjectKeyId;
    }

    public X509CaConfig setSubjectKeyId(String subjectKeyId) {
        this.subjectKeyId = subjectKeyId;
        return this;
    }

    public int getSignatureAlgo() {
        return signatureAlgo;
    }

    public X509CaConfig setSignatureAlgo(int signatureAlgo) {
        this.signatureAlgo = signatureAlgo;
        return this;
    }

    public String getKeyLabel() {
        return keyLabel;
    }

    public X509CaConfig setKeyLabel(String keyLabel) {
        this.keyLabel = keyLabel;
        return this;
    }

    public String getUserPinPath() {
        return userPinPath;
    }

    public X509CaConfig setUserPinPath(String userPinPath) {
        this.userPinPath = userPinPath;
        return this;
    }
}
