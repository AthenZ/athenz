/**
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
'use strict';

var ZPEUpdater = require('../../src/ZPEUpdater');

var fs = require('fs');
var sinon = require('sinon');
var expect = require('chai').expect;
var cache = require('memory-cache');

var sandbox;

describe('ZPEUpdater', function () {
    beforeEach(function () {
        sandbox = sinon.sandbox.create();
    });

    afterEach(function () {
        sandbox.restore();
    });

    it('should test ZPEUpdater', function () {});

    it('should close an open policy directory watcher only once', function () {
        const watcher = { close: sandbox.spy() };
        sandbox.stub(fs, 'watch').returns(watcher);

        ZPEUpdater.watchPolicyDir();
        ZPEUpdater.closeWatcher();
        ZPEUpdater.closeWatcher();

        expect(watcher.close.callCount).to.equal(1);
    });

    it('should not throw if the policy directory cannot be watched', function () {
        sandbox.stub(fs, 'watch').throws(new Error('ENOENT'));

        expect(() => ZPEUpdater.watchPolicyDir()).to.not.throw();
        expect(() => ZPEUpdater.closeWatcher()).to.not.throw();
    });
});
