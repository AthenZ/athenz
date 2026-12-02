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
jest.mock('axios');
const axios = require('axios');
const rdlRest = require('../rdl-rest');

// transport errors from the http client carry the full request config,
// including forwarded cookies and the client certificate's private key
const transportError = (response) => {
    const err = new Error(
        'Client network socket disconnected before secure TLS connection was established'
    );
    err.code = 'ECONNRESET';
    err.config = {
        headers: { Cookie: 'okta_at=secret-okta-access-token' },
        httpsAgent: {
            options: {
                key: '-----BEGIN RSA PRIVATE KEY-----\nsecret\n-----END RSA PRIVATE KEY-----',
            },
        },
    };
    err.request = { socket: {} };
    if (response) {
        err.response = response;
    }
    return err;
};

const zmsClient = () =>
    rdlRest({
        apiHost: 'https://zms.example.com:4443/zms/v1',
        rdl: require('../config/zms.json'),
    })({ headers: {}, originalUrl: '/', query: {} });

describe('rdl-rest', () => {
    afterEach(() => {
        jest.resetAllMocks();
    });

    it('should not expose the request config of a transport error', (done) => {
        axios.request.mockRejectedValue(transportError());
        zmsClient().getDomain({ domain: 'athenz' }, (err, json) => {
            expect(json).toBeNull();
            expect(err.status).toBeUndefined();
            expect(err.error).toEqual({
                name: 'Error',
                code: 'ECONNRESET',
                message:
                    'Client network socket disconnected before secure TLS connection was established',
            });
            const logged = JSON.stringify(err);
            expect(logged).not.toContain('okta_at');
            expect(logged).not.toContain('PRIVATE KEY');
            done();
        });
    });

    it('should keep the status and server message of an error response', (done) => {
        axios.request.mockRejectedValue(
            transportError({
                status: 404,
                data: { code: 404, message: 'Domain not found' },
            })
        );
        zmsClient().getDomain({ domain: 'athenz' }, (err) => {
            expect(err.status).toEqual(404);
            expect(err.message).toEqual({
                code: 404,
                message: 'Domain not found',
            });
            const logged = JSON.stringify(err);
            expect(logged).not.toContain('okta_at');
            expect(logged).not.toContain('PRIVATE KEY');
            done();
        });
    });

    it('should return the response body on success', (done) => {
        axios.request.mockResolvedValue({
            status: 200,
            data: { name: 'athenz' },
        });
        zmsClient().getDomain({ domain: 'athenz' }, (err, json) => {
            expect(err).toBeNull();
            expect(json).toEqual({ name: 'athenz' });
            done();
        });
    });

    it('should send plain ASCII auditRef unchanged on Y-Audit-Ref', (done) => {
        axios.request.mockResolvedValue({
            status: 204,
            data: '',
        });
        zmsClient().putMembership(
            {
                domainName: 'sports',
                roleName: 'readers',
                memberName: 'user.test',
                auditRef: 'added using Athenz UI 100% + ok',
                membership: { memberName: 'user.test', roleName: 'readers' },
            },
            (err) => {
                expect(err).toBeNull();
                const headers = axios.request.mock.calls[0][0].headers;
                expect(headers['y-audit-ref']).toBe(
                    'added using Athenz UI 100% + ok'
                );
                expect(headers['y-audit-ref-encoding']).toBeUndefined();
                done();
            }
        );
    });

    it.each([
        [
            'mixed ASCII and Japanese',
            'justification (テスト) 実行',
            "UTF-8''justification%20%28%E3%83%86%E3%82%B9%E3%83%88%29%20%E5%AE%9F%E8%A1%8C",
        ],
        ['Japanese only', 'テスト', "UTF-8''%E3%83%86%E3%82%B9%E3%83%88"],
        ['Latin-1 above ASCII', 'café', "UTF-8''caf%C3%A9"],
        ['4-byte emoji', '👍', "UTF-8''%F0%9F%91%8D"],
        [
            "literal UTF-8'' prefix",
            "UTF-8''literal",
            "UTF-8''UTF-8%27%27literal",
        ],
        [
            "literal UTF-8'' prefix with percent escapes",
            "UTF-8''ticket%2D123",
            "UTF-8''UTF-8%27%27ticket%252D123",
        ],
        [
            "leading whitespace before literal UTF-8'' prefix",
            " UTF-8''%41",
            "UTF-8''%20UTF-8%27%27%2541",
        ],
        [
            'control chars stripped and tab preserved',
            'テスト\r\n\x00\t実行',
            "UTF-8''%E3%83%86%E3%82%B9%E3%83%88%09%E5%AE%9F%E8%A1%8C",
        ],
        ['unpaired UTF-16 surrogate', '\uD800', "UTF-8''%EF%BF%BD"],
    ])(
        'should RFC 8187 encode Y-Audit-Ref for %s',
        (label, auditRef, expected, done) => {
            axios.request.mockResolvedValue({
                status: 204,
                data: '',
            });
            zmsClient().putMembership(
                {
                    domainName: 'sports',
                    roleName: 'readers',
                    memberName: 'user.test',
                    auditRef,
                    membership: {
                        memberName: 'user.test',
                        roleName: 'readers',
                    },
                },
                (err) => {
                    expect(err).toBeNull();
                    const headers = axios.request.mock.calls[0][0].headers;
                    expect(headers['y-audit-ref']).toBe(expected);
                    expect(headers['y-audit-ref-encoding']).toBe('utf-8');
                    done();
                }
            );
        }
    );

    it("should encode bare UTF-8'' prefix for lossless round-trip", (done) => {
        axios.request.mockResolvedValue({
            status: 204,
            data: '',
        });
        zmsClient().putMembership(
            {
                domainName: 'sports',
                roleName: 'readers',
                memberName: 'user.test',
                auditRef: "UTF-8''",
                membership: { memberName: 'user.test', roleName: 'readers' },
            },
            (err) => {
                expect(err).toBeNull();
                expect(
                    axios.request.mock.calls[0][0].headers['y-audit-ref']
                ).toBe("UTF-8''UTF-8%27%27");
                expect(
                    axios.request.mock.calls[0][0].headers[
                        'y-audit-ref-encoding'
                    ]
                ).toBe('utf-8');
                done();
            }
        );
    });

    it('should not encode non-Y-Audit-Ref headers', (done) => {
        axios.request.mockResolvedValue({
            status: 204,
            data: '',
        });
        zmsClient().putMembership(
            {
                domainName: 'sports',
                roleName: 'readers',
                memberName: 'user.test',
                auditRef: 'ascii-ref',
                resourceOwner: 'owner-name',
                membership: { memberName: 'user.test', roleName: 'readers' },
            },
            (err) => {
                expect(err).toBeNull();
                const headers = axios.request.mock.calls[0][0].headers;
                expect(headers['y-audit-ref']).toBe('ascii-ref');
                expect(headers['y-audit-ref-encoding']).toBeUndefined();
                expect(headers['athenz-resource-owner']).toBe('owner-name');
                done();
            }
        );
    });
});
