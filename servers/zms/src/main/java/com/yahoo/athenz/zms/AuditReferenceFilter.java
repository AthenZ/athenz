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
package com.yahoo.athenz.zms;

import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.container.PreMatching;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/** Decodes explicitly encoded audit references before resource header injection. */
@Provider
@PreMatching
public class AuditReferenceFilter implements ContainerRequestFilter {

    static final String AUDIT_REF = "Y-Audit-Ref";
    static final String AUDIT_REF_ENCODING = "Y-Audit-Ref-Encoding";

    @Override
    public void filter(ContainerRequestContext requestContext) {
        MultivaluedMap<String, String> headers = requestContext.getHeaders();
        List<String> encodings = headers.get(AUDIT_REF_ENCODING);
        if (encodings == null) {
            return;
        }

        List<String> references = headers.get(AUDIT_REF);
        if (encodings.size() != 1 || !"base64".equalsIgnoreCase(encodings.get(0))
                || references == null || references.size() != 1 || references.get(0) == null) {
            reject(requestContext);
            return;
        }

        final String reference;
        try {
            byte[] bytes = Base64.getDecoder().decode(references.get(0));
            // The decoder reports malformed UTF-8 rather than replacing it,
            // since replacing characters would change the audit evidence.
            reference = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
        } catch (IllegalArgumentException | CharacterCodingException ex) {
            reject(requestContext);
            return;
        }

        // Encoding must not allow control characters to bypass HTTP validation.
        if (reference.codePoints().anyMatch(Character::isISOControl)) {
            reject(requestContext);
            return;
        }

        headers.put(AUDIT_REF, new ArrayList<>(List.of(reference)));
        headers.remove(AUDIT_REF_ENCODING);
    }

    private void reject(ContainerRequestContext requestContext) {
        requestContext.abortWith(Response.status(Response.Status.BAD_REQUEST)
                .type(MediaType.APPLICATION_JSON_TYPE)
                .entity(new ResourceError().code(400).message("Invalid encoded audit reference"))
                .build());
    }
}
