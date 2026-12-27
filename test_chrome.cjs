const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

test('worker validates origin, forwards numbers, and prevents parallel submission', () => {
  let listener, callback;
  const calls = [];
  const chrome = {
    runtime: {id: 'local-id', onMessage: {addListener(fn) {listener = fn;}},
      sendNativeMessage(host, data, fn) {calls.push({host, data}); callback = fn;}},
    action: {setBadgeText() {}, setTitle() {}}
  };
  vm.runInNewContext(fs.readFileSync(__dirname + '/chrome/worker.js', 'utf8'), {chrome, URL, Set});
  const sender = {id: 'local-id', tab: {id: 1}, url: 'https://api-example.duosecurity.com/frame/v4/auth/prompt'};
  const message = {action: 'verify', code: '007'};
  for (const url of ['https://evil.test/frame/prompt', 'http://api-example.duosecurity.com/frame/prompt',
                     'https://api-example.duosecurity.com.evil.test/frame/prompt',
                     'https://api-example.duosecurity.com/unrelated']) {
    assert.equal(listener(message, {...sender, url}, () => {}), false);
  }
  assert.equal(calls.length, 0);
  assert.equal(listener(message, sender, () => {}), true);
  assert.equal(calls[0].data.code, '007');
  assert.equal(calls[0].data.host, 'api-example.duosecurity.com');
  assert.equal(listener(message, sender, () => {}), false);
  assert.equal(calls.length, 1);
  callback({ok: true});
  assert.equal(listener({action: 'verify', code: 'abc'}, sender, () => {}), false);
});

test('content script extracts only an unambiguous visible code and deduplicates', () => {
  let mutation;
  let elements = [];
  const sent = [];
  const element = (text, visible = true) => ({innerText: text, getClientRects: () => visible ? [1] : []});
  vm.runInNewContext(fs.readFileSync(__dirname + '/chrome/content.js', 'utf8'), {
    location: {hostname: 'api-example.duosecurity.com'},
    document: {documentElement: {}, querySelectorAll: () => elements},
    getComputedStyle: () => ({visibility: 'visible'}),
    MutationObserver: class {constructor(fn) {mutation = fn;} observe() {}},
    chrome: {runtime: {sendMessage(message, callback) {sent.push(message); callback();}}},
    setTimeout: fn => fn(), clearTimeout() {}, Set
  });
  elements = [element('999', false), element('00 7')];
  mutation(); mutation();
  assert.equal(sent.length, 1);
  assert.equal(sent[0].code, '007');
  elements = [element('123'), element('456')];
  mutation();
  assert.equal(sent.length, 1);
  elements = [element('123456')];
  mutation();
  assert.equal(sent.length, 2);
});

test('content upgrades a waiting push to a number that appears while native host is busy', () => {
  let mutation, callback;
  let number = null;
  const sent = [];
  const element = text => ({innerText: text, getClientRects: () => [1]});
  vm.runInNewContext(fs.readFileSync(__dirname + '/chrome/content.js', 'utf8'), {
    location: {hostname: 'api-example.duosecurity.com'},
    document: {documentElement: {}, body: {innerText: 'Open the app to approve your notification'},
      querySelectorAll: selector => selector === '.verification-code' ?
        (number ? [element(number)] : []) : [element('Open Duo Mobile')]},
    getComputedStyle: () => ({visibility: 'visible'}),
    MutationObserver: class {constructor(fn) {mutation = fn;} observe() {}},
    chrome: {runtime: {sendMessage(message, fn) {sent.push(message); callback = fn;}}},
    setTimeout: fn => fn(), clearTimeout() {}, Set
  });
  assert.equal(sent[0].action, 'push');
  number = '007'; mutation();
  assert.equal(sent.length, 1);
  callback({needs_code: true});
  assert.equal(sent.length, 2);
  assert.equal(sent[1].action, 'verify');
  assert.equal(sent[1].code, '007');
});

test('popup checks status without requesting an approval', () => {
  const elements = {status: {}, last: {}, check: {addEventListener() {}}};
  const messages = [];
  vm.runInNewContext(fs.readFileSync(__dirname + '/chrome/popup.js', 'utf8'), {
    document: {getElementById: id => elements[id]}, Date,
    chrome: {runtime: {sendNativeMessage(name, message, callback) {
      messages.push(message.action);
      callback({ok: true, pending: 0, last_result: null});
    }}}
  });
  assert.deepEqual(messages, ['health']);
  assert.match(elements.status.textContent, /Connected to Duo/);
  assert.match(elements.last.textContent, /No approval attempt/);
  assert.equal(elements.check.disabled, false);
});
