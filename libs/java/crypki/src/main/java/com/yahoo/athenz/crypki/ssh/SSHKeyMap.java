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

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.yahoo.athenz.crypki.CrypkiException;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * Maps the Athenz {@code sshCertSignerKeyId} to a backend key, separately for
 * host and user certificates since both use the same Athenz id:
 *
 * <pre>
 * {
 *   "host": { "default": "&lt;backend key&gt;", "tenant-a": "&lt;backend key&gt;" },
 *   "user": { "default": "&lt;backend key&gt;" }
 * }
 * </pre>
 *
 * The {@code default} entry is used when no key id is requested. An id without
 * an entry is rejected instead of falling back to the default key.
 */
public final class SSHKeyMap {

    static final String DEFAULT_ID = "default";

    private final Map<String, Map<String, String>> keys;

    private SSHKeyMap(Map<String, Map<String, String>> keys) {
        this.keys = keys;
    }

    public static SSHKeyMap fromProperties() {
        final String path = System.getProperty(SSHConsts.PROP_KEY_MAP_PATH, "");
        if (path.isEmpty()) {
            throw new CrypkiException("Missing " + SSHConsts.PROP_KEY_MAP_PATH);
        }
        return load(path);
    }

    static SSHKeyMap load(String path) {
        try {
            JsonNode root = new ObjectMapper().readTree(Files.readString(Path.of(path)));
            Map<String, Map<String, String>> keys = new LinkedHashMap<>();
            root.fields().forEachRemaining(type -> {
                if (!SSHConsts.CERT_TYPE_HOST.equals(type.getKey()) && !SSHConsts.CERT_TYPE_USER.equals(type.getKey())) {
                    throw new CrypkiException("unknown certificate type " + type.getKey());
                }
                Map<String, String> entries = new LinkedHashMap<>();
                type.getValue().fields().forEachRemaining(entry -> {
                    final String keyId = entry.getValue().asText("").strip();
                    if (keyId.isEmpty()) {
                        throw new CrypkiException("missing key for " + type.getKey() + "/" + entry.getKey());
                    }
                    entries.put(entry.getKey(), keyId);
                });
                keys.put(type.getKey(), entries);
            });
            if (keys.values().stream().allMatch(Map::isEmpty)) {
                throw new CrypkiException("no keys defined");
            }
            return new SSHKeyMap(keys);
        } catch (Exception ex) {
            throw new CrypkiException("Invalid SSH key map " + path + ": " + ex.getMessage(), ex);
        }
    }

    String resolve(String certType, String signerKeyId) {
        final String id = signerKeyId == null || signerKeyId.isEmpty() ? DEFAULT_ID : signerKeyId;
        final String keyId = keys.getOrDefault(certType, Map.of()).get(id);
        if (keyId == null) {
            throw new CrypkiException(400, "No SSH " + certType + " key configured for signer key id " + id);
        }
        return keyId;
    }

    /**
     * All distinct backend keys, for backends that load their keys at startup.
     */
    public Collection<String> getKeyIds() {
        Set<String> keyIds = new LinkedHashSet<>();
        keys.values().forEach(entries -> keyIds.addAll(entries.values()));
        return keyIds;
    }
}
