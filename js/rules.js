/*
 * Scam Signal — rule engine.
 * Pure functions, no network. Runs in the browser (window.ScamRules) and in Node (require).
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.ScamRules = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // ASCII keywords get word boundaries; CJK keywords are matched as-is.
  const w = (s) => '\\b(?:' + s + ')\\b';

  /*
   * Keyword categories. weight = points when the category fires at least once.
   * Each extra *different* keyword in the same category adds +5 (max +15).
   */
  const CATEGORIES = {
    otp: {
      weight: 45,
      patterns: [
        w('otp|tac|one[- ]?time (?:password|pin|code)|verification code|security code|cvv|pin(?: number)?|password'),
        w('kod (?:pengesahan|keselamatan|tac|otp)|kata laluan|nombor pin'),
        '验证码|驗證碼|密码|密碼|安全码|安全碼|一次性密码|动态码|動態碼',
      ],
    },
    personal: {
      weight: 30,
      patterns: [
        w('ic number|nric|mykad|identity card|card number|account number|bank (?:account )?details|date of birth|online banking (?:id|username)'),
        w('no\\.? ?(?:kad pengenalan|ic|akaun)|nombor (?:ic|akaun|kad)|butiran bank|maklumat peribadi'),
        '身份证|身份證|银行账号|銀行賬號|银行户口|卡号|卡號|户口号码|戶口號碼|个人资料|個人資料',
      ],
    },
    secrecy: {
      weight: 30,
      patterns: [
        w("do(?: not|n'?t) tell (?:anyone|anybody|your family|the bank)|keep (?:this|it) (?:a )?(?:secret|confidential)|confidential"),
        w('jangan (?:beritahu|bagitahu|maklumkan) (?:sesiapa|keluarga|bank)|rahsiakan|sulit'),
        '不要告诉|不要告訴|别告诉|別告訴|保密|不要跟.{0,6}说|不要跟.{0,6}說',
      ],
    },
    apk: {
      weight: 35,
      patterns: [
        w('apk|download (?:the |our |this )?app|install (?:the |our |this )?app|anydesk|teamviewer|screen ?share'),
        w('muat turun (?:aplikasi|apk)|pasang aplikasi'),
        '下载.{0,4}(?:app|应用|應用|软件|軟件)|下載.{0,4}(?:app|應用|軟件)|安装.{0,4}(?:app|应用|软件)|安裝|远程控制|遠程控制',
      ],
    },
    threat: {
      weight: 25,
      patterns: [
        w('arrest(?:ed)?|warrant|suspend(?:ed)?|blocked|frozen|freeze|legal action|money laundering|lawsuit|blacklist(?:ed)?|summons|deactivat(?:e|ed)|terminated'),
        w('ditangkap|tangkap|waran|digantung|disekat|dibekukan|beku|tindakan undang-undang|pengubahan wang haram|saman|senarai hitam'),
        '逮捕|通缉|通緝|冻结|凍結|封锁|封鎖|停用|洗钱|洗錢|法律行动|法律行動|起诉|起訴|黑名单|黑名單|传票|傳票',
      ],
    },
    newnumber: {
      weight: 25,
      patterns: [
        w('(?:this is )?my new number|new (?:phone )?number|changed my number|lost my phone|phone (?:is )?(?:broken|spoilt)'),
        w('nombor baru|tukar nombor|telefon (?:rosak|hilang)'),
        '换新号码|換新號碼|换号码|換號碼|新号码|新號碼|手机坏了|手機壞了|手机掉了|手機掉了',
      ],
    },
    job: {
      weight: 35,
      patterns: [
        w('part[- ]?time|work from home|earn rm ?\\d+|daily (?:income|salary)|commission|like (?:videos|posts)|guaranteed (?:return|profit)s?|high returns?|passive income|investment'),
        w('kerja sambilan|kerja dari rumah|pendapatan harian|komisen|pelaburan|pulangan tinggi|untung dijamin'),
        '兼职|兼職|在家工作|日赚|日賺|佣金|傭金|点赞|點讚|投资|投資|高回报|高回報|稳赚|穩賺|保本',
      ],
    },
    prize: {
      weight: 25,
      patterns: [
        w("congratulations|you(?:'ve| have)? won|winner|prize|reward|free gift|claim (?:your|now)|lucky draw|cash ?back|bonus"),
        w('tahniah|anda (?:telah )?menang|hadiah|ganjaran|cabutan bertuah|percuma|tuntut'),
        '恭喜|中奖|中獎|奖品|獎品|奖金|獎金|免费|免費|领取|領取|幸运抽奖|幸運抽獎',
      ],
    },
    urgency: {
      weight: 20,
      patterns: [
        w('urgent(?:ly)?|immediately|right away|asap|act now|pay now|today only|last chance|final (?:notice|reminder|warning)|within \\d+ ?(?:hours?|hrs?|minutes?|mins?)|expir(?:e|es|ed|y)'),
        w('segera|serta-merta|dalam masa \\d+ ?(?:jam|minit)|hari ini sahaja|tamat tempoh|notis terakhir|amaran terakhir|sekarang juga'),
        '紧急|緊急|立即|马上|馬上|立刻|尽快|盡快|\\d+\\s*小时内|\\d+\\s*小時內|今天内|今天內|最后通知|最後通知|逾期|过期|過期|限时|限時|急用|急需',
      ],
    },
    money: {
      weight: 15,
      patterns: [
        w('transfer|bank[- ]?in|pay(?:ment)?|deposit|top[- ]?up|(?:processing|admin|shipping|delivery|customs|handling) fee|fee|refund|e-?wallet|crypto|usdt|bitcoin|gift card'),
        w('pindah(?:kan)? (?:wang|duit)|pindahan|bayar(?:an)?|yuran|cagaran|tambah nilai|bayaran balik'),
        '转账|轉賬|转\\s*(?:rm|钱|帳|账)|轉\\s*(?:rm|錢|帳)|汇款|匯款|付款|手续费|手續費|押金|充值|退款|保证金|保證金|借钱|借錢|借我',
      ],
    },
    impersonation: {
      weight: 10,
      patterns: [
        w("bank negara|bnm|lhdn|inland revenue|pdrm|police|inspector|court|customs|pos ?laju|parcel|package|courier|jpj|kwsp|epf|perkeso|socso|maybank|cimb|public bank|rhb|hong leong|ambank|bank islam|bsn|touch ?'?n ?go|tng|shopee|lazada"),
        w('polis|inspektor|mahkamah|kastam|kerajaan|bungkusan|kurier'),
        '警察|警方|警官|法院|海关|海關|国家银行|國家銀行|税务局|稅務局|公积金|公積金|银行|銀行|快递|快遞|包裹',
      ],
    },
    contact: {
      weight: 10,
      patterns: [
        w("call (?:this number|us|me|now|0\\d)|whatsapp (?:me|us)|add (?:me|us)|telegram|wechat|click (?:the |this )?link"),
        w('hubungi|telefon (?:nombor|kami)|klik pautan'),
        '加我|联系我|聯繫我|打这个号码|打這個號碼|点击链接|點擊鏈接',
      ],
    },
  };

  // Order used when two highlights start at the same place.
  const PRIORITY = ['link', 'otp', 'personal', 'secrecy', 'apk', 'threat', 'newnumber', 'job', 'prize', 'urgency', 'money', 'impersonation', 'contact'];

  // A mention of OTP right after one of these is a safety warning, not a request
  // ("Never share your TAC", "Jangan kongsi TAC", "请勿透露验证码").
  const NEGATION = /(never|do not|don'?t|dont|jangan|tidak|usah|不要|切勿|请勿|請勿|别|別|勿)/i;

  // ---------- Links ----------
  const URL_RE = /(?:https?:\/\/|www\.)[^\s<>"'，。、）)]+|\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:com|net|org|my|xyz|top|site|online|info|link|click|ly|cc|io|me|app|shop|vip|live|icu|buzz|club|co|in|cn|id|sg|tk|ml|ga|cf|gq|pw|ws|to|gl|gd|at|is)\b(?:\/[^\s<>"'，。、）)]*)?/gi;

  const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 's.id', 'cutt.ly', 'rb.gy', 'is.gd', 'shorturl.at', 'tiny.cc', 'ow.ly', 'goo.gl', 't.ly', 'v.gd', 'wa.link', 'linktr.ee', 'shorturl.asia'];
  const BAD_TLDS = ['xyz', 'top', 'site', 'online', 'click', 'vip', 'live', 'icu', 'buzz', 'club', 'tk', 'ml', 'ga', 'cf', 'gq', 'pw', 'shop', 'link', 'cc', 'ws'];

  // brand keyword (as it appears inside a domain) -> official domains
  const BRANDS = {
    maybank: ['maybank2u.com.my', 'maybank.com', 'maybank.com.my'],
    cimb: ['cimb.com.my', 'cimbclicks.com.my', 'cimb.com'],
    pbebank: ['pbebank.com'],
    publicbank: ['pbebank.com', 'publicbank.com.my'],
    rhb: ['rhbgroup.com', 'rhb.com.my'],
    hongleong: ['hlb.com.my', 'hongleong.com.my'],
    ambank: ['ambank.com.my', 'ambankgroup.com'],
    bankislam: ['bankislam.com', 'bankislam.com.my'],
    mybsn: ['mybsn.com.my'],
    lhdn: ['hasil.gov.my'],
    hasil: ['hasil.gov.my'],
    pdrm: ['rmp.gov.my'],
    poslaju: ['pos.com.my'],
    jpj: ['jpj.gov.my'],
    touchngo: ['touchngo.com.my', 'tngdigital.com.my'],
    tngdigital: ['tngdigital.com.my'],
    shopee: ['shopee.com.my', 'shopee.com'],
    lazada: ['lazada.com.my', 'lazada.com'],
    kwsp: ['kwsp.gov.my'],
    perkeso: ['perkeso.gov.my'],
    paypal: ['paypal.com'],
  };

  const isUnder = (host, domain) => host === domain || host.endsWith('.' + domain);

  function parseHost(url) {
    let s = url.replace(/^[a-z]+:\/\//i, '');
    s = s.split(/[\/?#]/)[0].toLowerCase();
    s = s.replace(/:\d+$/, '').replace(/^www\./, '');
    return s;
  }

  function analyzeLink(url) {
    const host = parseHost(url);
    const reasons = [];
    let brand = null;
    let weight = 15;

    const officialList = [].concat(...Object.values(BRANDS));
    const official = /\.gov\.my$/.test(host) || officialList.some((d) => isUnder(host, d));

    if (official) {
      return { url, host, reasons: ['official'], brand: null, weight: 5 };
    }

    const flat = host.replace(/[-.]/g, '');
    for (const key of Object.keys(BRANDS)) {
      if (flat.includes(key)) { brand = key; break; }
    }
    if (brand) { reasons.push('lookalike'); weight += 35; }
    if (SHORTENERS.some((d) => isUnder(host, d))) { reasons.push('shortener'); weight += 20; }
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) { reasons.push('ip'); weight += 30; }
    const tld = host.split('.').pop();
    if (BAD_TLDS.includes(tld)) { reasons.push('badTld'); weight += 20; }
    if (/^http:\/\//i.test(url)) { reasons.push('http'); weight += 10; }
    if (/\.apk(?:$|[?#])/i.test(url)) { reasons.push('apkfile'); weight += 35; }
    if (host.includes('xn--')) { reasons.push('punycode'); weight += 30; }
    if (!reasons.length) reasons.push('unknown');

    return { url, host, reasons, brand, tld: '.' + tld, weight: Math.min(weight, 55) };
  }

  // ---------- Main ----------
  function analyze(text) {
    text = String(text || '');
    const spans = [];
    const signals = [];

    // Links
    const links = [];
    for (const m of text.matchAll(URL_RE)) {
      let url = m[0].replace(/[.,!?;:]+$/, '');
      if (!url.includes('.') || /^\d+(\.\d+)*$/.test(url)) continue;
      links.push(analyzeLink(url));
      spans.push({ start: m.index, end: m.index + url.length, cat: 'link' });
    }
    if (links.length) {
      signals.push({ cat: 'link', weight: Math.max(...links.map((l) => l.weight)), matches: links.map((l) => l.url) });
    }

    // Keyword categories
    for (const [cat, def] of Object.entries(CATEGORIES)) {
      const found = new Set();
      for (const src of def.patterns) {
        const re = new RegExp(src, 'gi');
        for (const m of text.matchAll(re)) {
          if (!m[0]) continue;
          const start = m.index;
          const end = start + m[0].length;
          // Skip keywords that sit inside a link (e.g. "maybank" in maybank-verify.xyz)
          if (spans.some((s) => s.cat === 'link' && start >= s.start && end <= s.end)) continue;
          if (cat === 'otp') {
            const before = text.slice(Math.max(0, start - 40), start).split(/[.!?。！？\n]/).pop();
            if (NEGATION.test(before)) continue;
          }
          found.add(m[0].toLowerCase());
          spans.push({ start, end, cat });
        }
      }
      if (found.size) {
        const bonus = Math.min((found.size - 1) * 5, 15);
        signals.push({ cat, weight: def.weight + bonus, matches: [...found] });
      }
    }

    const has = (c) => signals.some((s) => s.cat === c);
    let score = signals.reduce((sum, s) => sum + s.weight, 0);

    // Asking for OTP together with anything else = almost certainly a scam.
    if (has('otp') && ['link', 'impersonation', 'money', 'urgency', 'threat', 'contact'].some(has)) score += 20;

    const level = score >= 60 ? 'red' : score >= 30 ? 'yellow' : 'green';

    signals.sort((a, b) => b.weight - a.weight);
    return { score, level, signals, links, spans: cleanSpans(spans) };
  }

  // Remove overlapping highlight spans; earlier / longer / higher-priority wins.
  function cleanSpans(spans) {
    const sorted = spans.slice().sort((a, b) =>
      a.start - b.start || (b.end - b.start) - (a.end - a.start) || PRIORITY.indexOf(a.cat) - PRIORITY.indexOf(b.cat));
    const out = [];
    let lastEnd = -1;
    for (const s of sorted) {
      if (s.start >= lastEnd) { out.push(s); lastEnd = s.end; }
    }
    return out;
  }

  // Which "what to do next" steps to show, in order.
  function actionsFor(res) {
    const has = (c) => res.signals.some((s) => s.cat === c);
    const a = [];
    if (res.level === 'green') {
      if (has('link')) a.push('noClick');
      a.push('greenTip');
      return a;
    }
    if (res.level === 'red' && (has('money') || has('otp') || has('personal'))) a.push('call997');
    if (has('link') || has('contact')) a.push('noClick');
    if (has('otp') || has('personal')) a.push('noOtp');
    if (has('money') || has('job') || has('prize')) a.push('noPay');
    if (has('newnumber')) a.push('verifyFamily');
    if (has('apk') || res.links.some((l) => l.reasons.includes('apkfile'))) a.push('noApk');
    if (has('job')) a.push('jobWarn');
    if (has('impersonation') || has('threat')) a.push('callOfficial');
    a.push('tellFamily');
    if (has('money') || has('contact') || has('newnumber') || has('job')) a.push('semak');
    a.push('call997');
    if (res.level === 'red') a.push('block');
    return [...new Set(a)];
  }

  return { analyze, actionsFor, analyzeLink, CATEGORIES };
});
