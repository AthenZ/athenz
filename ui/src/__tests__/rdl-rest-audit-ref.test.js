/** @jest-environment node */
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
const http = require('http');
const rdlRest = require('../rdl-rest');

describe('rdl-rest Y-Audit-Ref header transport', () => {
    let server;
    let baseUrl;
    let capturedHeaders;
    let capturedEncodingHeaders;

    beforeAll((done) => {
        server = http.createServer((req, res) => {
            capturedHeaders.push(req.headers['y-audit-ref']);
            capturedEncodingHeaders.push(req.headers['y-audit-ref-encoding']);
            res.statusCode = 200;
            res.setHeader('content-type', 'application/json');
            res.end(JSON.stringify({}));
        });
        server.listen(0, '127.0.0.1', () => {
            baseUrl = `http://127.0.0.1:${server.address().port}/zms/v1`;
            done();
        });
    });

    beforeEach(() => {
        capturedHeaders = [];
        capturedEncodingHeaders = [];
    });

    afterAll((done) => {
        if (server) {
            server.close(done);
        } else {
            done();
        }
    });

    const callPutMembership = (auditRef) =>
        new Promise((resolve, reject) => {
            const client = rdlRest({
                apiHost: baseUrl,
                rdl: require('../config/zms.json'),
            })({ headers: {}, originalUrl: '/', query: {} });
            client.putMembership(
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
                (err, json) => {
                    if (err) {
                        reject(err);
                    } else {
                        resolve(json);
                    }
                }
            );
        });

    it('preserves mixed ASCII and Japanese characters in Y-Audit-Ref', async () => {
        await callPutMembership('justification (テスト) 実行');
        expect(capturedHeaders[0]).toBe(
            "UTF-8''justification%20%28%E3%83%86%E3%82%B9%E3%83%88%29%20%E5%AE%9F%E8%A1%8C"
        );
        expect(capturedEncodingHeaders[0]).toBe('utf-8');
    });

    it('does not strip non-Latin-1-only justification to an empty header', async () => {
        await callPutMembership('テスト');
        expect(capturedHeaders[0]).toBe("UTF-8''%E3%83%86%E3%82%B9%E3%83%88");
        expect(capturedEncodingHeaders[0]).toBe('utf-8');
    });

    it('sends plain ASCII justification unchanged', async () => {
        await callPutMembership('added using Athenz UI 100% + ok');
        expect(capturedHeaders[0]).toBe('added using Athenz UI 100% + ok');
        expect(capturedEncodingHeaders[0]).toBeUndefined();
    });

    it("encodes literal UTF-8'' prefix for lossless round-trip", async () => {
        await callPutMembership("UTF-8''literal");
        expect(capturedHeaders[0]).toBe("UTF-8''UTF-8%27%27literal");
        expect(capturedEncodingHeaders[0]).toBe('utf-8');
    });

    it("preserves a leading-space literal UTF-8'' prefix", async () => {
        await callPutMembership(" UTF-8''%41");
        expect(capturedHeaders[0]).toBe("UTF-8''%20UTF-8%27%27%2541");
        expect(capturedEncodingHeaders[0]).toBe('utf-8');
    });

    it('round-trips the encoded value through the server decoder', async () => {
        // mirrors what ZMS does with an opted-in value, so the transport and the
        // decoding rule are verified together
        const decode = (value) => {
            if (!/^utf-8''/i.test(value)) {
                return value;
            }
            return Buffer.from(
                value
                    .slice(7)
                    .replace(/%([0-9A-Fa-f]{2})/g, (m, hex) =>
                        String.fromCharCode(parseInt(hex, 16))
                    ),
                'binary'
            ).toString('utf8');
        };
        await callPutMembership('justification (テスト) 実行');
        expect(decode(capturedHeaders[0])).toBe('justification (テスト) 実行');

        await callPutMembership(" UTF-8''%41");
        expect(decode(capturedHeaders[1])).toBe(" UTF-8''%41");
    });
});
