const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const os = require('node:os');
const path = require('node:path');
const {spawnSync} = require('node:child_process');
const root = path.resolve(__dirname, '..');

for (const scenario of ['verified', 'ordinary', 'ambiguous', 'rejected-code', 'expired-enrollment']) {
  test(`content → worker → native framing → signed HTTPS → fixture: ${scenario}`, () => {
    const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'duo-integration-'));
    const auditPath = path.join(temp, 'audit.json');
    const badges = [];
    let listener, sent = 0;
    const workerChrome = {
      runtime: {id: 'fixture-extension', onMessage: {addListener(fn) {listener = fn;}},
        sendNativeMessage(name, data, callback) {
          assert.equal(name, 'local.duo.number_verification');
          const bytes = Buffer.from(JSON.stringify(data));
          const header = Buffer.alloc(4); header.writeUInt32LE(bytes.length);
          const result = spawnSync('python3', [path.join(__dirname, 'native_integration.py'), scenario, auditPath],
            {input: Buffer.concat([header, bytes]), timeout: 20000});
          assert.equal(result.status, 0, result.stderr?.toString());
          assert.equal(result.stdout.readUInt32LE(0), result.stdout.length - 4);
          const response = JSON.parse(result.stdout.subarray(4));
          assert.equal(result.stdout.includes(Buffer.from('007')), false);
          callback(response);
        }},
      action: {setBadgeText({text}) {badges.push(text);}, setTitle() {}}
    };
    try {
      vm.runInNewContext(fs.readFileSync(path.join(root, 'chrome/worker.js'), 'utf8'),
                         {chrome: workerChrome, URL, Set});
      const ordinary = scenario === 'ordinary';
      const element = text => ({innerText: text, getClientRects: () => [1]});
      const document = {
        documentElement: {},
        body: {innerText: ordinary ? 'You need to open the app to approve your Duo Push notification…' : 'Enter code in Duo Mobile'},
        querySelectorAll(selector) {
          if (selector === '.verification-code') return ordinary ? [] : [element('00 7')];
          return ordinary ? [element('Open Duo Mobile')] : [element('Enter code in Duo Mobile')];
        }
      };
      vm.runInNewContext(fs.readFileSync(path.join(root, 'chrome/content.js'), 'utf8'), {
        location: {hostname: 'api-fixture.duosecurity.com'}, document,
        getComputedStyle: () => ({visibility: 'visible'}),
        MutationObserver: class {observe() {}},
        setTimeout, clearTimeout, Set,
        chrome: {runtime: {sendMessage(message, callback) {
          sent++;
          listener(message, {id: 'fixture-extension', tab: {id: 1},
            url: 'https://api-fixture.duosecurity.com/frame/v4/auth/prompt'}, callback);
        }}}
      });
      assert.equal(sent, 1);
      const audit = JSON.parse(fs.readFileSync(auditPath));
      const success = ['ordinary', 'verified'].includes(scenario);
      assert.equal(badges.at(-1), success ? 'OK' : '!');
      assert.equal(audit.approved, success ? 1 : 0);
      assert.equal(audit.post, ['ambiguous', 'expired-enrollment'].includes(scenario) ? 0 : 1);
      assert.equal(audit.verified_signatures, audit.get + audit.post);
      assert.equal(audit.server_error, undefined);
      assert.equal(audit.enrolled, true);
    } finally {
      fs.rmSync(temp, {recursive: true, force: true});
    }
  });
}
