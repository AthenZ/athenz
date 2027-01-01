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

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

/**
 * SSH wire encoding (RFC 4251, section 5).
 */
final class SSHWriter {

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();

    SSHWriter raw(byte[] value) {
        out.writeBytes(value);
        return this;
    }

    SSHWriter uint32(int value) {
        return raw(ByteBuffer.allocate(Integer.BYTES).putInt(value).array());
    }

    SSHWriter uint64(long value) {
        return raw(ByteBuffer.allocate(Long.BYTES).putLong(value).array());
    }

    SSHWriter string(byte[] value) {
        return uint32(value.length).raw(value);
    }

    SSHWriter string(String value) {
        return string(value.getBytes(StandardCharsets.UTF_8));
    }

    SSHWriter mpint(BigInteger value) {
        return string(value.toByteArray());
    }

    byte[] toByteArray() {
        return out.toByteArray();
    }
}
