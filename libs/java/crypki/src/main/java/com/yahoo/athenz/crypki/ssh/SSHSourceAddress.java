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

import com.yahoo.athenz.crypki.CrypkiException;

import java.math.BigInteger;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Value of the {@code source-address} critical option. Only IP addresses and
 * CIDR blocks are accepted: names are never resolved, and an invalid entry
 * fails the request since sshd rejects the certificate otherwise.
 */
final class SSHSourceAddress {

    private static final String OCTET = "(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
    private static final Pattern IPV4 = Pattern.compile(OCTET + "(\\." + OCTET + "){3}");
    // must start with a hex digit or a colon, otherwise InetAddress treats it as a
    // host name. no colon before the first one, so matching never has to backtrack
    static final Pattern IPV6 = Pattern.compile("([0-9a-fA-F][0-9a-fA-F.]*)?:[0-9a-fA-F:.]*");
    private static final Pattern PREFIX = Pattern.compile("\\d{1,3}");

    private SSHSourceAddress() {
    }

    static String toOption(List<String> sources) {
        return sources.stream().map(SSHSourceAddress::toCidr).distinct().collect(Collectors.joining(","));
    }

    static boolean isIpAddress(String value) {
        return parse(value) != null;
    }

    private static String toCidr(String source) {
        final String value = source == null ? "" : source;
        final int slash = value.indexOf('/');
        final String address = slash < 0 ? value : value.substring(0, slash);
        final byte[] bytes = parse(address);
        if (bytes == null) {
            throw invalid(source);
        }
        final int bits = bytes.length * Byte.SIZE;
        if (slash < 0) {
            return address + "/" + bits;
        }
        final String prefix = value.substring(slash + 1);
        if (!PREFIX.matcher(prefix).matches() || Integer.parseInt(prefix) > bits) {
            throw invalid(source);
        }
        // sshd refuses the whole list if a block has any host bits set
        final int hostBits = bits - Integer.parseInt(prefix);
        final BigInteger number = new BigInteger(1, bytes);
        if (number.signum() != 0 && number.getLowestSetBit() < hostBits) {
            throw invalid(source);
        }
        return value;
    }

    // both patterns only match address literals, so there is no DNS lookup
    private static byte[] parse(String address) {
        final boolean ipv6 = IPV6.matcher(address).matches();
        if (!ipv6 && !IPV4.matcher(address).matches()) {
            return null;
        }
        try {
            final byte[] bytes = InetAddress.getByName(address).getAddress();
            // java turns IPv4-mapped IPv6 addresses into IPv4
            return ipv6 && bytes.length == Integer.BYTES ? null : bytes;
        } catch (UnknownHostException ex) {
            return null;
        }
    }

    private static CrypkiException invalid(String source) {
        return new CrypkiException(400, "Invalid SSH source address: " + source);
    }
}
