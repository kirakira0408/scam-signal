// Run: node tests/rules.test.js
const assert = require('assert');
const { analyze, actionsFor, analyzeLink } = require('../js/rules.js');
const { samples, ui, signals, actions, linkReasons } = require('../js/i18n.js');

let pass = 0;
let fail = 0;
function test(name, fn) {
  try { fn(); pass++; console.log('  ok   ' + name); }
  catch (e) { fail++; console.log('  FAIL ' + name + '\n       ' + e.message); }
}
const cats = (r) => r.signals.map((s) => s.cat);

console.log('Samples');
for (const s of samples) {
  test(`${s.label.en} -> ${s.expect}`, () => {
    const r = analyze(s.text);
    assert.strictEqual(r.level, s.expect, `got ${r.level} (score ${r.score}, ${cats(r).join(',')})`);
  });
}

console.log('Edge cases');
test('real bank notice "Never share your TAC" is not red', () => {
  const r = analyze('Maybank: RM50.00 transferred to ALI on 06/12. Never share your TAC with anyone.');
  assert.ok(!cats(r).includes('otp'), 'otp should be ignored after "never share"');
  assert.notStrictEqual(r.level, 'red');
});
test('BM "Jangan kongsi TAC" is a warning, not a request', () => {
  assert.ok(!cats(analyze('Jangan kongsi TAC anda dengan sesiapa.')).includes('otp'));
});
test('中文 "请勿透露验证码" is a warning', () => {
  assert.ok(!cats(analyze('请勿向任何人透露验证码。')).includes('otp'));
});
test('asking for OTP is caught', () => {
  assert.ok(cats(analyze('Please send me the OTP you just received')).includes('otp'));
});
test('empty text is green', () => {
  assert.strictEqual(analyze('').level, 'green');
});
test('money amounts are not links', () => {
  assert.strictEqual(analyze('RM1.50 and 3.14').links.length, 0);
});
test('official domain gets low weight', () => {
  const l = analyzeLink('https://www.maybank2u.com.my/home');
  assert.deepStrictEqual(l.reasons, ['official']);
});
test('lookalike + bad TLD + http', () => {
  const l = analyzeLink('http://maybank-secure.xyz/login');
  assert.ok(l.reasons.includes('lookalike') && l.reasons.includes('badTld') && l.reasons.includes('http'));
});
test('shortener detected', () => {
  assert.ok(analyzeLink('bit.ly/abc').reasons.includes('shortener'));
});
test('apk link detected', () => {
  assert.ok(analyzeLink('https://example.com/app.apk').reasons.includes('apkfile'));
});
test('highlight spans never overlap', () => {
  for (const s of samples) {
    const sp = analyze(s.text).spans;
    for (let i = 1; i < sp.length; i++) assert.ok(sp[i].start >= sp[i - 1].end);
  }
});
test('red money scam tells user to call 997 first', () => {
  const r = analyze(samples[4].text);
  assert.strictEqual(actionsFor(r)[0], 'call997');
});

console.log('Translations complete');
for (const lang of ['zh', 'en', 'ms']) {
  test(`${lang} has every key`, () => {
    for (const k of Object.keys(ui.en)) assert.ok(ui[lang][k], `ui.${k}`);
    for (const k of Object.keys(signals.en)) assert.ok(signals[lang][k], `signals.${k}`);
    for (const k of Object.keys(actions.en)) assert.ok(actions[lang][k], `actions.${k}`);
    for (const k of Object.keys(linkReasons.en)) assert.ok(linkReasons[lang][k], `linkReasons.${k}`);
  });
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
