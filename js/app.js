/* Scam Signal — UI. Everything runs locally; no network calls. */
(function () {
  'use strict';

  const $ = (s) => document.querySelector(s);
  const store = {
    get(k) { try { return localStorage.getItem(k); } catch (e) { return null; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* private mode */ } },
  };

  const GROUP = {
    otp: 'danger', personal: 'danger', secrecy: 'danger', apk: 'danger', money: 'danger',
    urgency: 'pressure', threat: 'pressure',
    impersonation: 'pretend', newnumber: 'pretend', contact: 'pretend',
    link: 'link', job: 'lure', prize: 'lure',
  };
  const SPEECH_LANG = { zh: 'zh-CN', en: 'en-GB', ms: 'ms-MY' };
  const HTML_LANG = { zh: 'zh-Hans', en: 'en', ms: 'ms' };

  let lang = store.get('ss-lang') || detectLang();
  let elder = store.get('ss-elder') === '1';
  let last = null; // { text, res }

  function detectLang() {
    const l = (navigator.language || 'en').toLowerCase();
    if (l.startsWith('zh')) return 'zh';
    if (l.startsWith('ms')) return 'ms';
    return 'en';
  }

  const t = (k) => (I18N.ui[lang] && I18N.ui[lang][k]) || I18N.ui.en[k] || k;
  const sig = (cat) => I18N.signals[lang][cat];
  const esc = (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const swatch = (cat) => `<i class="sw hl-${cat}" aria-hidden="true"></i>`;

  // ---------- language & mode ----------
  function applyLang() {
    document.documentElement.lang = HTML_LANG[lang];
    document.querySelectorAll('[data-i18n]').forEach((el) => { el.textContent = t(el.dataset.i18n); });
    document.querySelectorAll('[data-i18n-ph]').forEach((el) => { el.placeholder = t(el.dataset.i18nPh); });
    document.querySelectorAll('[data-lang]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.lang === lang)));
    renderSamples();
    updateDetailsToggle();
    stopSpeaking();
    if (last) render(last.text, last.res, false);
  }

  function applyElder() {
    document.body.classList.toggle('elder', elder);
    $('#elderToggle').checked = elder;
    $('#details').classList.remove('open');
    updateDetailsToggle();
  }

  function updateDetailsToggle() {
    const open = $('#details').classList.contains('open');
    $('#toggleDetails').textContent = t(open ? 'hideDetails' : 'showDetails');
    $('#toggleDetails').setAttribute('aria-expanded', String(open));
  }

  function renderSamples() {
    const box = $('#sampleList');
    box.innerHTML = '';
    I18N.samples.forEach((s) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'chip';
      b.textContent = s.label[lang];
      b.addEventListener('click', () => { $('#msg').value = s.text; check(); });
      box.appendChild(b);
    });
  }

  // ---------- check ----------
  function check() {
    const text = $('#msg').value.trim();
    if (!text) { notice(t('empty')); $('#msg').focus(); return; }
    notice('');
    render(text, ScamRules.analyze(text), true);
  }

  function render(text, res, scroll) {
    last = { text, res };
    $('#result').hidden = false;

    const v = $('#verdict');
    v.className = 'card verdict ' + res.level;
    $('#verdictTitle').textContent = t(res.level + 'Title');
    $('#verdictSub').textContent = t(res.level + 'Sub');
    const titles = res.signals.map((s) => sig(s.cat).title);
    $('#verdictFound').textContent = titles.length ? `${t('found')} ${titles.join(' · ')}` : '';

    // Spot: highlighted message
    let html = '';
    let pos = 0;
    for (const sp of res.spans) {
      html += esc(text.slice(pos, sp.start));
      html += `<mark class="hl-${sp.cat}" title="${esc(sig(sp.cat).title)}">${esc(text.slice(sp.start, sp.end))}</mark>`;
      pos = sp.end;
    }
    html += esc(text.slice(pos));
    $('#highlighted').innerHTML = html;

    const usedCats = [...new Set(res.spans.map((s) => s.cat))];
    $('#legend').innerHTML = usedCats.map((c) => `<span>${swatch(c)}${esc(sig(c).title)}</span>`).join('');

    // Understand: each signal explained
    const list = $('#signalList');
    if (!res.signals.length) {
      list.innerHTML = `<li>${esc(t('noSignals'))}</li>`;
    } else {
      list.innerHTML = res.signals.map((s) => {
        const info = sig(s.cat);
        let extra = '';
        if (s.cat === 'link') {
          extra = '<ul class="link-list">' + res.links.map((l) =>
            `<li><span class="url">${esc(l.url)}</span><br>${l.reasons.map((r) => esc(linkReason(r, l))).join(' · ')}</li>`).join('') + '</ul>';
        } else {
          extra = '<div class="sig-words">' + s.matches.slice(0, 6).map((m) => `<code>${esc(m)}</code>`).join('') + '</div>';
        }
        return `<li>${swatch(s.cat)}<div><div class="sig-title">${esc(info.title)}</div><div class="sig-why">${esc(info.why)}</div>${extra}</div></li>`;
      }).join('');
    }

    // Respond: next steps
    $('#actionList').innerHTML = ScamRules.actionsFor(res).map((a) => `<li>${esc(I18N.actions[lang][a])}</li>`).join('');

    if (scroll) {
      stopSpeaking();
      $('#result').scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  }

  function linkReason(r, l) {
    const brand = l.brand ? l.brand.charAt(0).toUpperCase() + l.brand.slice(1) : '';
    return I18N.linkReasons[lang][r].replace('{brand}', brand).replace('{tld}', l.tld || '');
  }

  function notice(msg) { $('#notice').textContent = msg; }

  // ---------- share to family ----------
  function shareText() {
    const { text, res } = last;
    const found = res.signals.map((s) => sig(s.cat).title).join(lang === 'zh' ? '、' : ', ');
    const icon = { red: '🔴', yellow: '🟡', green: '🟢' }[res.level];
    const excerpt = text.length > 300 ? text.slice(0, 300) + '…' : text;
    return [
      t('shareHeader'),
      `${t('shareResult')} ${icon} ${t(res.level + 'Title')}`,
      found ? `${t('shareFound')} ${found}` : '',
      '',
      `${t('shareMsg')}`,
      `「${excerpt}」`,
      '',
      t('shareAsk'),
    ].filter((x, i, arr) => x !== '' || arr[i - 1] !== '').join('\n');
  }

  async function share() {
    if (!last) return;
    const text = shareText();
    if (navigator.share) {
      try { await navigator.share({ text }); return; } catch (e) { if (e && e.name === 'AbortError') return; }
    }
    // Fallback: open WhatsApp with the text ready; user picks the family member.
    const win = window.open('https://wa.me/?text=' + encodeURIComponent(text), '_blank');
    if (win) win.opener = null; else copy(text);
  }

  async function copy(text) {
    try { await navigator.clipboard.writeText(text); notice(t('copied')); }
    catch (e) { notice(''); window.prompt(t('copied'), text); }
  }

  // ---------- read aloud ----------
  let speaking = false;
  function speak() {
    if (!('speechSynthesis' in window) || !last) return;
    if (speaking) { stopSpeaking(); return; }
    const { res } = last;
    const parts = [t(res.level + 'Title'), t(res.level + 'Sub')];
    res.signals.forEach((s) => parts.push(sig(s.cat).title + '。' + sig(s.cat).why));
    ScamRules.actionsFor(res).forEach((a) => parts.push(I18N.actions[lang][a]));
    const u = new SpeechSynthesisUtterance(parts.join('。 ').replace(/semakmule\.rmp\.gov\.my/g, 'Semak Mule'));
    u.lang = SPEECH_LANG[lang];
    u.rate = 0.9;
    u.onend = u.onerror = () => { speaking = false; $('#speakBtn').textContent = t('speak'); };
    speechSynthesis.cancel();
    speechSynthesis.speak(u);
    speaking = true;
    $('#speakBtn').textContent = t('stop');
  }
  function stopSpeaking() {
    if ('speechSynthesis' in window) speechSynthesis.cancel();
    speaking = false;
    const b = $('#speakBtn');
    if (b) b.textContent = t('speak');
  }

  // ---------- wiring ----------
  $('#checkBtn').addEventListener('click', check);
  $('#clearBtn').addEventListener('click', () => {
    $('#msg').value = ''; $('#result').hidden = true; last = null; notice(''); stopSpeaking(); $('#msg').focus();
  });
  $('#pasteBtn').addEventListener('click', async () => {
    try {
      const txt = await navigator.clipboard.readText();
      if (txt) { $('#msg').value = txt; check(); } else notice(t('pasteFail'));
    } catch (e) { notice(t('pasteFail')); $('#msg').focus(); }
  });
  // Pasting straight into the box checks immediately — one less step for elders.
  $('#msg').addEventListener('paste', () => setTimeout(check, 0));
  $('#msg').addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) check(); });

  document.querySelectorAll('[data-lang]').forEach((b) => b.addEventListener('click', () => {
    lang = b.dataset.lang; store.set('ss-lang', lang); applyLang();
  }));
  $('#elderToggle').addEventListener('change', (e) => {
    elder = e.target.checked; store.set('ss-elder', elder ? '1' : '0'); applyElder();
  });
  $('#toggleDetails').addEventListener('click', () => {
    $('#details').classList.toggle('open'); updateDetailsToggle();
  });
  $('#shareBtn').addEventListener('click', share);
  $('#speakBtn').addEventListener('click', speak);
  if (!('speechSynthesis' in window)) $('#speakBtn').hidden = true;

  applyElder();
  applyLang();
})();
