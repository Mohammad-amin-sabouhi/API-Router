/* ============ API Router public site — bilingual (fa/en) hash-router SPA ============ */
(function () {
  'use strict';

  const $ = (s, el) => (el || document).querySelector(s);
  const $$ = (s, el) => Array.from((el || document).querySelectorAll(s));
  const ORIGIN = location.origin;
  const V1 = ORIGIN + '/v1';
  const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const store = {
    get: k => { try { return localStorage.getItem('ar.' + k) || ''; } catch { return ''; } },
    set: (k, v) => { try { localStorage.setItem('ar.' + k, v); } catch { } },
  };

  /* ================= i18n ================= */
  let LANG = store.get('lang') === 'en' ? 'en' : 'fa';
  const T = {
    /* chrome */
    'nav.home': ['خانه', 'Home'],
    'nav.models': ['مدل‌ها', 'Models'],
    'nav.docs': ['مستندات', 'Docs'],
    'nav.tools': ['ابزارها', 'Tools'],
    'nav.github': ['گیت‌هاب', 'GitHub'],
    'nav.start': ['شروع سریع', 'Quick start'],
    'foot.tagline': ['دروازهٔ یکپارچهٔ API مدل‌های زبانی — روی Cloudflare Workers یا سرور خودتان', 'Unified API gateway for AI models — on Cloudflare Workers or your own server'],
    'foot.status': ['وضعیت سرویس', 'Service status'],
    'foot.models': ['مدل‌ها', 'Models'],
    'foot.docs': ['مستندات', 'Docs'],
    'foot.tools': ['ابزارها', 'Tools'],
    'ui.copy': ['کپی', 'Copy'],
    'ui.copied': ['✓ کپی شد', '✓ Copied'],
    'ui.clickCopy': ['کلیک = کپی', 'Click to copy'],
    'lang.switch': ['تغییر زبان به انگلیسی', 'Switch language to Persian'],
    'top.back': ['بازگشت به بالای صفحه', 'Back to top'],

    /* titles */
    'title.home': ['دروازهٔ یکپارچهٔ API مدل‌های زبانی', 'Unified API gateway for AI models'],
    'title.models': ['مدل‌های موجود', 'Available models'],
    'title.docs': ['مستندات', 'Documentation'],
    'title.tools': ['ابزارها و دستیارهای کدنویسی', 'Coding tools & agents'],

    /* hero */
    'hero.kicker.live': ['دروازهٔ فعال', 'Gateway live'],
    'hero.kicker.ok': ['دروازهٔ فعال — همهٔ سرویس‌ها آنلاین', 'Gateway live — all channels online'],
    'hero.kicker.warn': ['دروازهٔ فعال — برخی کانال‌ها نامطمئن‌اند', 'Gateway live — some channels degraded'],
    'hero.kicker.bad': ['دروازهٔ فعال — برخی کانال‌ها قطع‌اند', 'Gateway live — some channels down'],
    'hero.title.rest': ['همه مدل‌های هوش مصنوعی', 'every AI model'],
    'hero.title.first': ['یک کلید،', 'One key,'],
    'hero.sub': ['API Router دروازه‌ای است میان اپلیکیشن شما و ده‌ها سرویس هوش مصنوعی: به‌جای جمع‌کردن چند کلید از چند سرویس مختلف، یک آدرس پایه و یک کلید می‌گیرید و هر مدلی را با فرمت استاندارد OpenAI یا Anthropic یا Gemini فرا می‌خوانید. مسیریاب خودش بهترین کانال سالم را برمی‌گزیند، کلیدها را می‌چرخاند و اگر کانالی خطا بدهد، بی‌وقفه سراغ کانال بعدی می‌رود.',
      'API Router sits between your app and dozens of AI services: instead of collecting keys from many providers you get one base URL and one key, then call any model in standard OpenAI, Anthropic or Gemini format. The router picks the best healthy channel, rotates keys, and fails over to the next channel without a pause.'],
    'hero.cta.docs': ['شروع سریع', 'Quick start'],
    'hero.cta.github': ['سورس پروژه', 'View source'],
    'hero.base.label': ['آدرس پایه', 'Base URL'],
    'stat.models': ['مدل فعال', 'Live models'],
    'stat.requests': ['درخواست پردازش‌شده', 'Requests served'],
    'stat.providers': ['کانال بالادست', 'Upstream channels'],
    'stat.tokens': ['توکن مدیریت‌شده', 'Tokens routed'],

    /* home — how it works */
    'home.how.title': ['چطور کار می‌کند؟', 'How it works'],
    'home.how.sub': ['چهار قدم ساده — از صفر تا نخستین پاسخ، کمتر از یک دقیقه', 'Four simple steps — from zero to your first response in under a minute'],
    'step.1.t': ['کلید بگیرید', 'Get a key'],
    'step.1.p': ['کلید دسترسی <span class="mono" style="color:var(--acc2)">sk-gp-…</span> را از مدیر همین سرویس بگیرید. هر کلید می‌تواند سهمیه و فهرست مدل‌های مخصوص خودش را داشته باشد.', 'Get an <span class="mono" style="color:var(--acc2)">sk-gp-…</span> key from this deployment\'s admin. Each key can carry its own quota and model allow-list.'],
    'step.2.t': ['آدرس پایه را بگذارید', 'Set the base URL'],
    'step.2.p': ['به‌جای آدرس OpenAI، دامنهٔ همین سرویس را در پیکربندی ابزار یا ابزار توسعهٔ خودتان وارد کنید؛ یک بار می‌گذارید و تمام.', 'Instead of the OpenAI address, point your SDK or tool at this deployment\'s domain. Set it once and you are done.'],
    'step.3.t': ['مدل را فرا بخوانید', 'Call any model'],
    'step.3.p': ['نام هر مدلی که می‌خواهید را بفرستید — گفتگو، بینایی، کدنویسی، جست‌وجوی وب، تبدیل گفتار و… فهرست کامل در صفحهٔ مدل‌ها.', 'Send the name of any model you want — chat, vision, coding, web search, speech and more. The full list is on the Models page.'],
    'step.4.t': ['پاسخ بگیرید', 'Get the response'],
    'step.4.p': ['مسیریاب درخواست را در کسری از ثانیه تحلیل می‌کند، سالم‌ترین کانال را برمی‌گزیند و پاسخ را — جریانی یا کامل — همان‌گونه که انتظار دارید برمی‌گرداند.', 'The router analyzes the request in a fraction of a second, picks the healthiest channel and returns the response — streaming or complete — exactly as you expect.'],

    /* home — build your own */
    'home.build.kicker': ['متن‌باز · میزبانی شخصی', 'open source · self-hosted'],
    'home.build.title': ['این پلتفرم را برای خودت بساز', 'Build your own instance'],
    'home.build.sub': ['تمام این دروازه متن‌باز است و سورس کاملش در گیت‌هاب قرار دارد. همین حالا می‌توانید نسخهٔ خودتان را با دامنهٔ خودتان بسازید: انتشار روی Cloudflare Workers کلاً از داخل مرورگر و بدون هیچ ترمینالی انجام می‌شود و رایگان است — یا با یک دستور روی سرور خودتان اجرایش کنید.',
      'The whole gateway is open source and lives on GitHub. You can spin up your own instance on your own domain right now: deploying to Cloudflare Workers is done entirely from the browser with no terminal at all, on the free plan — or run it on your own machine with a single command.'],
    'home.build.cta1': ['دریافت سورس از گیت‌هاب', 'Get the source on GitHub'],
    'home.build.cta2': ['راهنمای کامل انتشار', 'Full deployment guide'],
    'bstep.1.t': ['سورس را بگیرید', 'Grab the source'],
    'bstep.1.p': ['از مخزن گیت‌هاب — دریافت ZIP یا <span class="mono" style="font-size:.72rem">git clone</span>', 'From the GitHub repository — download the ZIP or <span class="mono" style="font-size:.72rem">git clone</span>'],
    'bstep.2.t': ['روی Cloudflare منتشر کنید', 'Deploy on Cloudflare'],
    'bstep.2.p': ['کد را در پیشخوان Workers جای‌گذاری کنید و یک پایگاه‌دادهٔ D1 و اتصال Workers AI به آن بدهید — بدون ترمینال، روی طرح رایگان', 'Paste the code in the Workers dashboard and attach a D1 database plus the Workers AI binding — no terminal, on the free plan'],
    'bstep.3.t': ['یا با Node.js اجرا کنید', '… or run it with Node.js'],
    'bstep.3.p': ['روی سرور یا سیستم خودتان: <span class="mono" style="font-size:.72rem">node server.js</span> — بدون هیچ پیش‌نیازی', 'On your own server or machine: <span class="mono" style="font-size:.72rem">node server.js</span> — zero dependencies'],
    'bstep.4.t': ['دامنه و پنل', 'Domain & panel'],
    'bstep.4.p': ['دامنهٔ خود را وصل کنید، با <span class="mono" dir="ltr" style="font-size:.72rem">#Admin</span> وارد پنل شوید و سرویس‌ها و کلیدهایتان را اضافه کنید', 'Attach your domain, open <span class="mono" dir="ltr" style="font-size:.72rem">#Admin</span> to set the panel password, then add your providers and keys'],

    /* home — why */
    'home.why.sub': ['یک زیرساخت، همهٔ امکانات', 'One platform, every capability'],
    'feat.1.t': ['سازگار با همه‌چیز', 'Works with everything'],
    'feat.1.p': ['هر اپلیکیشنی که با OpenAI کار می‌کند بدون یک خط تغییر کد وصل می‌شود؛ Anthropic و Gemini هم با پروتکل خودشان پشتیبانی می‌شوند.', 'Any app that talks to OpenAI connects without changing a line of code; Anthropic and Gemini are supported over their own protocols.'],
    'feat.2.t': ['تشخیص هوشمند درخواست', 'Smart request routing'],
    'feat.2.p': ['مسیریاب هر درخواست را تحلیل می‌کند: اگر میان گفتگو تصویر بیاید مدل بینایی، اگر ابزار جست‌وجوی وب بخواهد مدل جست‌وجوگر، و اگر صدا بفرستید مدل صوتی — همان لحظه و خودکار به کار گرفته می‌شود.', 'The router inspects every request: if an image shows up mid-chat it brings in a vision model, a web-search tool brings in a search model, and audio gets a voice model — instantly and automatically.'],
    'feat.3.t': ['چند سرویس، چند کلید', 'Many providers, many keys'],
    'feat.3.p': ['هر تعداد سرویس‌دهنده و کلید بالادست اضافه کنید؛ تعویض خودکار به بهترین کانال، چرخش کلیدها، توازن بار و جابه‌جایی اضطراری برای پایداری بیشتر.', 'Add as many upstream providers and keys as you like; automatic best-channel switching, key rotation, load balancing and failover keep things stable.'],
    'feat.4.t': ['مدیریت مصرف', 'Usage control'],
    'feat.4.p': ['برای هر کلید می‌توانید سقف دلاری، سقف توکن، تعداد درخواست، فهرست مدل‌ها و نرخ درخواست در دقیقه تعیین کنید و گزارش کامل مصرف را ببینید.', 'For every key you can set a dollar cap, token cap, request count, model allow-list and requests-per-minute limit — with full usage logs.'],
    'feat.5.t': ['کلیدهای شما خصوصی می‌مانند', 'Your keys stay private'],
    'feat.5.p': ['کلیدهای اصلی سرویس‌ها فقط در پنل شما ذخیره می‌شوند؛ بیرون از سرویس تنها کلیدهای sk-gp دیده می‌شوند که هر لحظه قابل بازسازی و توقف‌اند.', 'Your upstream provider keys are stored only in your panel; outside it, only sk-gp keys are ever visible — and you can rotate or revoke them at any moment.'],
    'feat.6.t': ['آماده برای ابزارهای کدنویسی', 'Ready for coding tools'],
    'feat.6.p': ['Claude Code، Codex CLI، Cursor، Aider و ده‌ها ابزار دیگر مستقیم به همین آدرس پایه وصل می‌شوند — راهنمای اتصال هرکدام در صفحهٔ ابزارها.', 'Claude Code, Codex CLI, Cursor, Aider and dozens of other tools connect straight to this base URL — the Tools page has a guide for each one.'],

    /* home — endpoints + status + tools preview */
    'home.ep.title': ['مسیرهای دسترسی', 'API endpoints'],
    'home.ep.sub': ['فرمت استاندارد — با همان ابزارهایی که می‌شناسید', 'Standard formats — with the SDKs you already know'],
    'ep.chat': ['گفتگو', 'Chat'], 'ep.models': ['فهرست مدل‌ها', 'Model list'], 'ep.embed': ['برداری‌سازی متن', 'Embeddings'],
    'ep.anthropic': ['فرمت Anthropic', 'Anthropic format'], 'ep.gemini': ['فرمت Gemini', 'Gemini format'],
    'ep.image': ['تولید تصویر', 'Images'], 'ep.speech': ['تبدیل گفتار', 'Speech'], 'ep.prefix': ['پیشوند اختیاری', 'Optional prefix'],
    'home.st.title': ['تابلوی وضعیت زنده', 'Live status board'],
    'home.st.sub': ['سلامت لحظه‌ای کانال‌های بالادست از دید خودِ مسیریاب', 'Instant health of upstream channels, as seen by the router itself'],
    'home.st.link': ['بررسی سلامت سرویس', 'Service health'],
    'st.ok': ['سالم', 'healthy'], 'st.deg': ['نامطمئن', 'degraded'], 'st.down': ['قطع', 'down'], 'st.unk': ['تست‌نشده', 'untested'],
    'st.free': ['رایگان', 'free'],
    'st.meta': ['{k} کلید · {m} مدل', '{k} keys · {m} models'],
    'home.st.off': ['تابلوی وضعیت عمومی فعلاً فعال نیست.', 'The public status board is currently disabled.'],
    'home.st.auto': ['به‌طور خودکار هر ۴۵ ثانیه به‌روز می‌شود', 'Auto-refreshes every 45 seconds'],
    'home.tools.title': ['ابزارهایی که وصل می‌شوند', 'Tools that plug right in'],
    'home.tools.sub': ['راهنمای اتصال هرکدام در صفحهٔ ابزارها', 'Connection guides for each one on the Tools page'],
    'home.tools.more': ['مشاهدهٔ همهٔ ابزارها', 'See all tools'],
    'badge.cli': ['خط فرمان', 'CLI'], 'badge.ide': ['ویرایشگر', 'IDE'], 'badge.ext': ['افزونه', 'Extension'], 'badge.app': ['اپلیکیشن', 'App'],

    /* models */
    'models.title': ['مدل‌های موجود', 'Available models'],
    'models.sub': ['همهٔ مدل‌هایی که با کلید API Router قابل فراخوانی‌اند — دسته‌بندی‌شده بر پایهٔ قابلیت: بینایی، گفتار به متن، جست‌وجوی وب، کدنویسی و…',
      'Every model you can call with an API Router key — grouped by capability: vision, speech-to-text, web search, coding and more.'],
    'models.search': ['جست‌وجوی مدل…', 'Search models…'],
    'models.all': ['همه', 'All'],
    'models.none': ['با این پالایه مدلی پیدا نشد.', 'No models match this filter.'],
    'models.empty': ['هنوز کانالی اضافه نشده است.', 'No channels configured yet.'],
    'models.count': ['{n} مدل', '{n} models'],
    'models.free': ['رایگان', 'free'],
    'models.price.note': ['قیمت‌ها برآورد دلاری به‌ازای هر یک میلیون توکن است و مبنای محاسبهٔ سهمیهٔ کلیدهاست.',
      'Prices are estimated USD per 1M tokens — the basis for key quota accounting.'],
    'models.price.in': ['ورودی', 'in'], 'models.price.out': ['خروجی', 'out'],

    /* tools */
    'tools.title': ['ابزارها و دستیارهای کدنویسی', 'Coding tools & agents'],
    'tools.sub': ['محبوب‌ترین دستیارها و نرم‌افزارها — پیوندها به صفحهٔ رسمی هر ابزار است و همیشه آخرین نسخه را می‌بینید؛ برای هرکدام روش اتصال به API Router هم آمده است.',
      'The most popular agents and apps — links go to each tool\'s official page, and every card shows how to point it at API Router.'],
    'tools.official': ['صفحهٔ رسمی', 'Official page'],
    'tools.connect': ['اتصال به API Router', 'Connect to API Router'],

    /* docs */
    'docs.title': ['مستندات', 'Documentation'],
    'docs.sub': ['همه‌چیز برای شروع با کلید API Router — نمونه‌کدها به‌طور خودکار با کلید خودتان پر می‌شوند', 'Everything you need to start with an API Router key — samples auto-fill with your own key'],
    'docs.key': ['کلید خود را اینجا بگذارید (فقط در مرورگر خودتان ذخیره می‌شود):', 'Paste your key here (stored only in your own browser):'],
    'docs.sec.start': ['شروع سریع', 'Quick start'],
    'docs.sec.baseurl': ['آدرس پایه و کلید', 'Base URL & key'],
    'docs.sec.endpoints': ['مسیرهای دسترسی', 'Endpoints'],
    'docs.sec.samples': ['نمونه‌کدها', 'Sample code'],
    'docs.sec.smart': ['مسیریابی هوشمند', 'Smart routing'],
    'docs.sec.clients': ['اتصال ابزارها', 'Connect your tools'],
    'docs.sec.build': ['ساخت نسخه خودتان', 'Self-hosting'],
    'docs.sec.free': ['مدل‌های رایگان', 'Free models'],
    'docs.sec.errors': ['خطاها', 'Errors'],
    'docs.sec.limits': ['سهمیه و نرخ', 'Quotas & rate limits'],
    'docs.sec.faq': ['پرسش‌های پرتکرار', 'FAQ'],
    'docs.headers': ['هدرها', 'Headers'],
  };
  const t = (k, v) => {
    const e = T[k];
    let s = e ? (LANG === 'en' ? e[1] : e[0]) : k;
    if (v) for (const x of Object.keys(v)) s = s.split('{' + x + '}').join(v[x]);
    return s;
  };
  const num = n => Number(n || 0).toLocaleString(LANG === 'fa' ? 'fa-IR' : 'en-US');
  const faDigits = s => String(s).replace(/\d/g, d => '۰۱۲۳۴۵۶۷۸۹'[d]);
  const nNum = n => LANG === 'fa' ? faDigits(n) : String(n);
  const nBadge = n => LANG === 'fa' ? faDigits(String(n).padStart(2, '0')) : String(n).padStart(2, '0');

  function applyLang(re) {
    document.documentElement.lang = LANG;
    document.documentElement.dir = LANG === 'fa' ? 'rtl' : 'ltr';
    $$('[data-i18n]').forEach(el => { el.textContent = t(el.dataset.i18n); });
    const lb = $('#langBtn');
    if (lb) { lb.querySelector('span').textContent = LANG === 'fa' ? 'EN' : 'FA'; lb.title = t('lang.switch'); }
    if (re) route();
  }

  /* ---------- icons ---------- */
  const IC = {
    search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/></svg>',
    copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg>',
    zap: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M13 2 3 14h8l-1 8 11-13h-9l1-7Z"/></svg>',
    key: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="8" cy="14" r="4.5"/><path d="m11.5 10.5 8-8 2 2-2 2 2 2-3 3-2-2-2 2"/></svg>',
    shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2 4 6v6c0 5 3.4 8.6 8 10 4.6-1.4 8-5 8-10V6l-8-4Z"/></svg>',
    layers: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="m12 2 9 5-9 5-9-5 9-5Z"/><path d="m3 12 9 5 9-5M3 17l9 5 9-5"/></svg>',
    swit: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M16 3h5v5M8 21H3v-5"/><path d="M21 3 12 12M3 21l9-9"/></svg>',
    chart: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 3v18h18"/><path d="M7 15l4-5 3 3 5-7"/></svg>',
    book: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 4h9a3 3 0 0 1 3 3v13H7a3 3 0 0 0-3 3V4Z"/><path d="M20 4v16h-4"/></svg>',
    term: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="m5 7 5 5-5 5"/><path d="M13 17h6"/></svg>',
    download: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3v12m0 0 4-4m-4 4-4-4"/><path d="M4 21h16"/></svg>',
    refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12a9 9 0 1 1-2.6-6.4"/><path d="M21 3v6h-6"/></svg>',
    github: '<svg viewBox="0 0 24 24" fill="currentColor"><path d="M12 .5A11.5 11.5 0 0 0 .5 12a11.5 11.5 0 0 0 7.86 10.92c.58.1.79-.25.79-.56v-2.17c-3.2.7-3.87-1.37-3.87-1.37-.53-1.33-1.28-1.68-1.28-1.68-1.05-.72.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.77 2.7 1.26 3.36.96.1-.75.4-1.26.73-1.55-2.55-.29-5.23-1.28-5.23-5.68 0-1.26.45-2.28 1.19-3.09-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.18 1.18a11 11 0 0 1 5.79 0c2.2-1.49 3.17-1.18 3.17-1.18.63 1.59.23 2.76.11 3.05.74.81 1.19 1.83 1.19 3.09 0 4.41-2.69 5.38-5.25 5.67.41.36.78 1.05.78 2.13v3.16c0 .31.2.67.8.55A11.5 11.5 0 0 0 23.5 12 11.5 11.5 0 0 0 12 .5Z"/></svg>',
    brain: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9.5 2A2.5 2.5 0 0 0 7 4.5v.55A3.5 3.5 0 0 0 4.5 8.5c0 .64.17 1.23.47 1.75A3.5 3.5 0 0 0 3 13.5 3.5 3.5 0 0 0 6 17v.5A2.5 2.5 0 0 0 8.5 20c1.2 0 2.2-.83 2.45-1.94A2.5 2.5 0 0 0 13.5 20a2.5 2.5 0 0 0 2.5-2.5V17a3.5 3.5 0 0 0 3-3.5 3.5 3.5 0 0 0-1.97-3.14c.3-.52.47-1.11.47-1.75a3.5 3.5 0 0 0-3-3.47V4.5A2.5 2.5 0 0 0 12.5 2c-1.2 0-2.25.83-2.5 1.94"/><path d="M12 2v20"/></svg>',
    up: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 19V5m0 0-6 6m6-6 6 6"/></svg>',
  };

  /* ---------- constants ---------- */
  const GITHUB_URL = 'https://github.com/Mohammad-amin-sabouhi/API-Router';
  const CAPS_META = {
    chat: { fa: 'گفتگو و چت', en: 'Chat' },
    vision: { fa: 'بینایی (تصویر)', en: 'Vision' },
    reasoning: { fa: 'استدلال', en: 'Reasoning' },
    code: { fa: 'کدنویسی', en: 'Coding' },
    websearch: { fa: 'جست‌وجوی وب', en: 'Web search' },
    audiochat: { fa: 'گفتگوی صوتی', en: 'Voice chat' },
    stt: { fa: 'گفتار به متن', en: 'Speech-to-text' },
    tts: { fa: 'متن به گفتار', en: 'Text-to-speech' },
    embed: { fa: 'برداری‌سازی', en: 'Embeddings' },
    rerank: { fa: 'مرتب‌سازی مجدد', en: 'Reranking' },
    imagegen: { fa: 'تولید تصویر', en: 'Image generation' },
    video: { fa: 'تولید ویدئو', en: 'Video generation' },
    moderation: { fa: 'ایمنی محتوا', en: 'Moderation' },
  };
  const CAP_GROUP_ORDER = ['chat', 'vision', 'reasoning', 'code', 'websearch', 'audiochat', 'stt', 'tts', 'embed', 'imagegen', 'video', 'rerank', 'moderation'];
  const capLabel = c => CAPS_META[c] ? CAPS_META[c][LANG] : c;
  const capBadge = c => CAPS_META[c] ? `<i class="capb c-${c}" title="${esc(capLabel(c))}">${esc(capLabel(c))}</i>` : '';

  /* ---------- state / data ---------- */
  const state = { modelsQuery: '', modelsCap: '' };
  let statsPromise = null;
  let statusTimer = null;
  function getStats() {
    if (!statsPromise) statsPromise = fetch('/api/public/stats').then(r => r.json()).catch(() => null);
    return statsPromise;
  }
  function resetStats() { statsPromise = null; }

  function myKey() { return store.get('key') || 'sk-gp-YOUR-KEY'; }
  function withKey(text) { return text.split('sk-gp-YOUR-KEY').join(myKey()).split('ORIGIN').join(ORIGIN); }
  const usd = v => '$' + Number(v || 0).toFixed(2).replace(/\.00$/, '').replace(/(\.\d)0$/, '$1');

  /* ---------- code block ---------- */
  let codeUid = 0;
  function codeBlock(tabs) {
    const id = 'ct' + (++codeUid);
    const tabBtns = tabs.map((x, i) => `<button data-ct="${id}" data-i="${i}" class="${i === 0 ? 'on' : ''}">${esc(x.label)}</button>`).join('');
    const panes = tabs.map((x, i) => `
      <div class="codebox" data-pane="${id}" style="${i === 0 ? '' : 'display:none'}">
        <button class="copy-btn" data-copy>${IC.copy} ${t('ui.copy')}</button>
        <pre>${esc(withKey(x.code))}</pre>
      </div>`).join('');
    return `<div class="codewrap"><div class="codetabs">${tabBtns}</div>${panes}</div>`;
  }

  /* ================= VIEWS ================= */

  /* ---------- home ---------- */
  function renderKicker(s) {
    const el = $('#heroKick');
    if (!el) return;
    const h = (s && s.health) || [];
    el.classList.remove('warn', 'bad');
    if (!h.length) { el.querySelector('.kt').textContent = t('hero.kicker.live'); return; }
    const downs = h.filter(p => p.state === 'down').length;
    const degs = h.filter(p => p.state === 'degraded').length;
    if (downs) { el.classList.add('bad'); el.querySelector('.kt').textContent = t('hero.kicker.bad'); }
    else if (degs) { el.classList.add('warn'); el.querySelector('.kt').textContent = t('hero.kicker.warn'); }
    else el.querySelector('.kt').textContent = t('hero.kicker.ok');
  }

  function renderStatus(s) {
    const el = $('#homeStatus');
    if (!el) return;
    const h = (s && s.health) || [];
    if (!h.length) { el.innerHTML = `<div class="empty">${t('home.st.off')}</div>`; return; }
    const states = { ok: [t('st.ok'), 'stt-ok'], degraded: [t('st.deg'), 'stt-deg'], down: [t('st.down'), 'stt-down'], unknown: [t('st.unk'), 'stt-unk'] };
    el.innerHTML = `<div class="status-board">` + h.map(p => {
      const st = states[p.state] || states.unknown;
      return `<div class="stt-row">
        <span class="stt-dot-big ${st[1]}"></span>
        <span class="stt-name">${esc(p.name)}${p.free ? ` <span class="stt-free">${t('st.free')}</span>` : ''}</span>
        <span class="stt-meta">${t('st.meta', { k: num(p.keys), m: num(p.models) })}</span>
        <span class="stt-lat">${p.latencyMs ? num(p.latencyMs) + 'ms' : '—'}</span>
        <span class="stt-state ${st[1]}">${st[0]}</span>
      </div>`;
    }).join('') + `</div>
    <div class="st-foot"><span class="st-auto">${IC.refresh} ${t('home.st.auto')}</span>
    <a class="btn ghost small" href="/healthz" target="_blank" rel="noopener">${t('home.st.link')} <span class="mono" dir="ltr">/healthz</span> →</a></div>`;
  }

  function viewHome(app) {
    const F = [
      [IC.swit, t('feat.1.t'), t('feat.1.p')],
      [IC.brain, t('feat.2.t'), t('feat.2.p')],
      [IC.layers, t('feat.3.t'), t('feat.3.p')],
      [IC.chart, t('feat.4.t'), t('feat.4.p')],
      [IC.shield, t('feat.5.t'), t('feat.5.p')],
      [IC.term, t('feat.6.t'), t('feat.6.p')],
    ];
    const steps = [1, 2, 3, 4].map(i => `
      <div class="step"><div class="n">${nBadge(i)}</div><h3>${t('step.' + i + '.t')}</h3><p>${t('step.' + i + '.p')}</p>
        <div class="snip">${esc(withKey(['Authorization: Bearer sk-gp-YOUR-KEY', 'base_url = "ORIGIN/v1"', '"model": "gpt-4o"', '"content": "…"'][i - 1]))}</div></div>`).join('');
    const bsteps = [1, 2, 3, 4].map(i => `
      <div class="bstep"><span class="bnum mono">${nNum(i)}</span><div><b>${t('bstep.' + i + '.t')}</b><span>${t('bstep.' + i + '.p')}</span></div></div>`).join('');
    const chips = [
      ['POST /v1/chat/completions', 'ep.chat'], ['GET /v1/models', 'ep.models'], ['POST /v1/embeddings', 'ep.embed'],
      ['POST /v1/messages', 'ep.anthropic'], ['POST /v1beta/models/{m}:generateContent', 'ep.gemini'],
      ['POST /v1/images/generations', 'ep.image'], ['POST /v1/audio/speech', 'ep.speech'],
      ['/openai/* · /anthropic/* · /gemini/*', 'ep.prefix'],
    ].map(([m, k]) => `<span class="chip"><span class="m">${esc(m)}</span><span class="tag">${t(k)}</span></span>`).join('');

    app.innerHTML = `
      <div class="fade-in">
      <div class="hero">
        <div class="hero-kicker" id="heroKick"><span class="pulse"></span> <span class="kt">${t('hero.kicker.live')}</span></div>
        <h1>${t('hero.title.first')} <span class="grad">${t('hero.title.rest')}</span></h1>
        <p class="hero-sub">${t('hero.sub')}</p>
        <div class="hero-cta">
          <a class="btn primary" href="#/docs">${IC.zap} ${t('hero.cta.docs')}</a>
          <a class="btn gh-btn" href="${GITHUB_URL}" target="_blank" rel="noopener">${IC.github} ${t('hero.cta.github')}</a>
        </div>
        <div class="hero-base"><span class="lbl">${t('hero.base.label')}</span><span class="url">${esc(V1)}</span><button data-copy-text="${esc(V1)}">${IC.copy} ${t('ui.copy')}</button></div>
        <div class="stats" id="heroStats"></div>
      </div>

      <div class="section">
        <div class="dots"><i></i><i></i><i></i></div>
        <div class="sec-head"><div class="sec-title"><span class="hash">#</span> ${t('home.how.title')}</div><div class="sec-sub">${t('home.how.sub')}</div></div>
        <div class="steps">${steps}</div>
      </div>

      <div class="section">
        <div class="build">
          <div class="build-grid">
            <div class="build-main">
              <div class="kicker mono">${t('home.build.kicker')}</div>
              <h2>${t('home.build.title')}</h2>
              <p class="build-sub">${t('home.build.sub')}</p>
              <div class="build-cta">
                <a class="btn primary" href="${GITHUB_URL}" target="_blank" rel="noopener">${IC.github} ${t('home.build.cta1')}</a>
                <a class="btn" href="#doc-build">${IC.book} ${t('home.build.cta2')}</a>
              </div>
              <div class="repo-card mono" data-copy-text="${GITHUB_URL}" title="${t('ui.clickCopy')}">
                ${IC.github}<span>${GITHUB_URL.replace('https://', '')}</span>${IC.copy}
              </div>
            </div>
            <div class="build-side">${bsteps}</div>
          </div>
        </div>
      </div>

      <div class="section">
        <div class="dots"><i></i><i></i><i></i></div>
        <div class="sec-head"><div class="sec-title">چرا <span class="grad mono" style="font-weight:800" dir="ltr">API Router</span>؟</div><div class="sec-sub">${t('home.why.sub')}</div></div>
        <div class="grid g3">${F.map(([ic, h, p]) => `<div class="card feat"><div class="ic">${ic}</div><h3>${h}</h3><p>${p}</p></div>`).join('')}</div>
      </div>

      <div class="section">
        <div class="dots"><i></i><i></i><i></i></div>
        <div class="sec-head"><div class="sec-title"><span class="hash">#</span> ${t('home.ep.title')}</div><div class="sec-sub">${t('home.ep.sub')}</div></div>
        <div class="chips">${chips}</div>
      </div>

      <div class="section">
        <div class="dots"><i></i><i></i><i></i></div>
        <div class="sec-head"><div class="sec-title"><span class="hash">#</span> ${t('home.st.title')}</div><div class="sec-sub">${t('home.st.sub')}</div></div>
        <div id="homeStatus"><div class="skeleton"><div class="bar"></div><div class="bar" style="max-width:340px"></div></div></div>
      </div>

      <div class="section">
        <div class="dots"><i></i><i></i><i></i></div>
        <div class="sec-head"><div class="sec-title"><span class="hash">#</span> ${t('home.tools.title')}</div><div class="sec-sub">${t('home.tools.sub')}</div></div>
        <div class="grid g4" id="homeTools"></div>
        <div style="margin-top:20px"><a class="btn ghost" href="#/tools">${t('home.tools.more')} →</a></div>
      </div>
      </div>`;

    /* stats + kicker + status board */
    getStats().then(s => {
      renderKicker(s);
      const el = $('#heroStats');
      if (el) {
        if (!s || !s.ok) { el.innerHTML = ''; }
        else {
          el.innerHTML = [
            [t('stat.models'), s.models], [t('stat.requests'), s.requests],
            [t('stat.providers'), s.providers], [t('stat.tokens'), s.tokens],
          ].map(([l, v]) => `<div class="stat"><div class="v" data-count="${Number(v) || 0}">${LANG === 'fa' ? '۰' : '0'}</div><div class="l">${l}</div></div>`).join('');
          $$('[data-count]', el).forEach((n, i) => animateCount(n, Number(n.dataset.count), i * 90));
        }
      }
      renderStatus(s);
    });

    /* tools preview */
    $('#homeTools').innerHTML = TOOLS.slice(0, 4).map(x => `
      <div class="card feat"><div class="ic mono" style="font-weight:800">${esc(x.initials)}</div><h3>${esc(x.name)}</h3><p>${esc(x.short[LANG])}</p>
        <div class="badges"><span class="badge ${esc(x.types[0])}">${t('badge.' + x.types[0])}</span></div></div>`).join('');

    /* auto-refresh the live board every 45 s */
    if (statusTimer) clearInterval(statusTimer);
    statusTimer = setInterval(async () => {
      if (!$('#homeStatus')) { clearInterval(statusTimer); statusTimer = null; return; }
      resetStats();
      const s = await getStats();
      if ($('#homeStatus')) { renderKicker(s); renderStatus(s); }
    }, 45000);
  }

  function animateCount(el, target, delay) {
    const dur = 900, t0 = performance.now() + (delay || 0);
    function frame(now) {
      if (now < t0) { requestAnimationFrame(frame); return; }
      const p = Math.min(1, (now - t0) / dur);
      el.textContent = num(Math.round(target * (1 - Math.pow(1 - p, 3))));
      if (p < 1) requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
  }

  /* ---------- models ---------- */
  function viewModels(app) {
    app.innerHTML = `<div class="wrap fade-in">
      <div class="sec-head"><div class="sec-title"><span class="hash">#</span> ${t('models.title')}</div>
        <div class="sec-sub">${t('models.sub')}</div></div>
      <div class="lb-tools">
        <div class="search">${IC.search}<input id="mSearch" placeholder="${t('models.search')}" value="${esc(state.modelsQuery)}" /></div>
        <div class="capchips" id="mChips"></div>
      </div>
      <p class="price-note">${t('models.price.note')}</p>
      <div id="mBody"><div class="skeleton"><div class="bar"></div><div class="bar" style="max-width:360px"></div></div></div>
    </div>`;
    getStats().then(s => {
      const body = $('#mBody');
      const chipsEl = $('#mChips');
      if (!s || !s.ok) { body.innerHTML = `<div class="empty">${t('models.empty')}</div>`; return; }
      const freeSet = new Set(s.freeModels || []);
      const cats = s.modelCats || {};
      const pricing = s.modelPricing || {};
      const allIds = (s.modelIds || []).slice().sort();

      const groupsOf = ids => {
        const byPrimary = new Map();
        for (const id of ids) {
          const caps = cats[id] || ['chat'];
          let primary = 'chat';
          for (const c of CAP_GROUP_ORDER) if (caps.includes(c) && c !== 'chat') {
            if (c === 'vision' && !/vision|-vl$|-vl-|(^|[^a-z])vl([^a-z]|$)|llava|pixtral|moondream|idefics|intern-?vl|cogvlm|glm-4v|step-1v|minicpm-?v/i.test(id)) break;
            primary = c; break;
          }
          if (!byPrimary.has(primary)) byPrimary.set(primary, []);
          byPrimary.get(primary).push({ id, caps });
        }
        return CAP_GROUP_ORDER.filter(g => byPrimary.has(g)).map(g => [g, byPrimary.get(g)]);
      };
      const render = () => {
        const chip = state.modelsCap || '';
        let ids = allIds.filter(id => !state.modelsQuery || id.toLowerCase().includes(state.modelsQuery.toLowerCase()));
        if (chip) ids = ids.filter(id => (cats[id] || []).includes(chip));
        if (!ids.length) {
          body.innerHTML = `<div class="empty">${allIds.length ? t('models.none') : t('models.empty')}</div>`;
          return;
        }
        body.innerHTML = groupsOf(ids).map(([g, list]) => `
          <div class="fam">
            <div class="fam-head">
              <span class="fam-ic">${capBadge(g)}</span>
              <span class="fam-name">${esc(capLabel(g))}</span>
              <span class="fam-count">${t('models.count', { n: num(list.length) })}</span>
            </div>
            <div class="model-grid">${list.map(m => {
              const pr = pricing[m.id];
              return `<div class="model-item">
                <span class="m-name">${esc(m.id)}${freeSet.has(m.id) ? ` <span class="m-free">${t('models.free')}</span>` : ''}</span>
                ${pr ? `<span class="m-price"><b>${t('models.price.in')}</b> ${usd(pr.in)} · <b>${t('models.price.out')}</b> ${usd(pr.out)} <i>/ 1M</i></span>` : ''}
                <span class="caps">${m.caps.filter(c => c !== 'chat' || m.caps.length === 1).map(capBadge).join('')}</span>
              </div>`;
            }).join('')}</div>
          </div>`).join('');
      };
      const chipList = [['', t('models.all'), allIds.length], ...CAP_GROUP_ORDER
        .map(c => [c, capLabel(c), allIds.filter(id => (cats[id] || []).includes(c)).length])
        .filter(([, , n]) => n > 0)];
      chipsEl.innerHTML = chipList.map(([c, label, n]) =>
        `<button class="capchip ${(!c && !state.modelsCap) || state.modelsCap === c ? 'on' : ''}" data-cap="${esc(c)}">${esc(label)}<span class="c">${num(n)}</span></button>`).join('');
      chipsEl.querySelectorAll('[data-cap]').forEach(b => b.onclick = () => {
        state.modelsCap = b.dataset.cap || '';
        chipsEl.querySelectorAll('[data-cap]').forEach(x => x.classList.toggle('on', x === b));
        render();
      });
      $('#mSearch').addEventListener('input', e => { state.modelsQuery = e.target.value; render(); });
      render();
    });
  }

  /* ---------- tools ---------- */
  const TOOLS = [
    {
      name: 'Claude Code', vendor: 'Anthropic', initials: 'CC', types: ['cli'],
      short: { fa: 'دستیار ترمینالی قدرتمند Anthropic برای کدنویسی — در VS Code و JetBrains هم هست.', en: 'Anthropic\'s powerful terminal coding agent — also inside VS Code and JetBrains.' },
      desc: { fa: 'دستیار رسمی Anthropic؛ ترمینال‌محور، با درک پروژه و اجرای ابزار. با متغیرهای محیطی به هر دروازهٔ سازگار با Anthropic وصل می‌شود.', en: 'Anthropic\'s official terminal agent with project awareness and tool use. Connects to any Anthropic-compatible gateway via environment variables.' },
      install: 'npm install -g @anthropic-ai/claude-code', url: 'https://claude.ai/claude-code',
      cfg: { title: ['اتصال به API Router (متغیرهای محیطی)', 'Connect to API Router (env vars)'], code: 'export ANTHROPIC_BASE_URL="ORIGIN"\nexport ANTHROPIC_AUTH_TOKEN="sk-gp-YOUR-KEY"\nclaude' },
    },
    {
      name: 'Codex CLI', vendor: 'OpenAI', initials: 'CX', types: ['cli'],
      short: { fa: 'دستیار ترمینالی متن‌باز OpenAI با مدل‌های GPT.', en: 'OpenAI\'s open-source terminal agent with GPT models.' },
      desc: { fa: 'دستیار کدنویسی متن‌باز OpenAI؛ سرویس‌دهندهٔ سفارشیِ سازگار با OpenAI را در فایل پیکربندی می‌پذیرد.', en: 'OpenAI\'s open-source coding agent; accepts a custom OpenAI-compatible provider in its config file.' },
      install: 'npm install -g @openai/codex', url: 'https://chatgpt.com/codex',
      cfg: { title: ['اتصال به API Router (~/.codex/config.toml)', 'Connect to API Router (~/.codex/config.toml)'], code: 'model = "gpt-4o"\nmodel_provider = "apirouter"\n\n[model_providers.apirouter]\nname = "API Router"\nbase_url = "ORIGIN/v1"\nenv_key = "APIROUTER_API_KEY"\nwire_api = "chat"' },
    },
    {
      name: 'Gemini CLI', vendor: 'Google', initials: 'GC', types: ['cli'],
      short: { fa: 'دستیار رسمی Google با مدل‌های Gemini — متن‌باز.', en: 'Google\'s official open-source Gemini agent.' },
      desc: { fa: 'دستیار ترمینالی Google؛ از سرویس‌دهنده‌های سفارشیِ سازگار با OpenAI در تنظیمات پشتیبانی می‌کند (مطابق مستندات رسمی).', en: 'Google\'s terminal agent; supports custom OpenAI-compatible providers in settings (per the official docs).' },
      install: 'npm install -g @google/gemini-cli', url: 'https://github.com/google-gemini/gemini-cli',
      cfg: { title: ['اتصال به API Router (~/.gemini/settings.json)', 'Connect to API Router (~/.gemini/settings.json)'], code: '{\n  "selectedType": "openai",\n  "providers": {\n    "apirouter": {\n      "name": "API Router",\n      "baseURL": "ORIGIN/v1",\n      "apiKeyEnvVar": "APIROUTER_API_KEY",\n      "models": [{ "id": "gpt-4o", "name": "gpt-4o" }]\n    }\n  }\n}' },
    },
    {
      name: 'GitHub Copilot CLI', vendor: 'GitHub', initials: 'GH', types: ['cli'],
      short: { fa: 'دستیار کدنویسی GitHub در ترمینال و همهٔ ویرایشگرهای اصلی.', en: 'GitHub\'s coding companion in the terminal and every major IDE.' },
      desc: { fa: 'دستیار و تکمیل کد GitHub که در VS Code، JetBrains و ترمینال کار می‌کند؛ با حساب GitHub فعال می‌شود.', en: 'GitHub\'s agent and code completion in VS Code, JetBrains and the terminal; activates with a GitHub account.' },
      install: 'npm install -g @github/copilot', url: 'https://github.com/features/copilot',
    },
    {
      name: 'OpenCode', vendor: 'OpenSource', initials: 'OC', types: ['cli'],
      short: { fa: 'دستیار کدنویسی متن‌باز با رابط ترمینالی زیبا و پشتیبانی از همهٔ سرویس‌دهنده‌ها.', en: 'Open-source coding agent with a beautiful TUI and support for every provider.' },
      desc: { fa: 'دستیار ترمینالی متن‌باز (جایگزین Claude Code) که هر نشانیِ سازگار با OpenAI را می‌پذیرد.', en: 'Open-source terminal agent (a Claude Code alternative) that accepts any OpenAI-compatible endpoint.' },
      install: 'npm install -g opencode-ai', url: 'https://opencode.ai',
      cfg: { title: ['اتصال به API Router (opencode.json)', 'Connect to API Router (opencode.json)'], code: '{\n  "provider": {\n    "apirouter": {\n      "npm": "@ai-sdk/openai-compatible",\n      "options": { "baseURL": "ORIGIN/v1", "apiKey": "sk-gp-YOUR-KEY" },\n      "models": { "gpt-4o": {} }\n    }\n  }\n}' },
    },
    {
      name: 'Aider', vendor: 'OpenSource', initials: 'AI', types: ['cli'],
      short: { fa: 'همراه برنامه‌نویسی هوشمند در ترمینال — ویرایش مستقیم فایل‌ها + git.', en: 'AI pair programmer in the terminal — direct file edits + git.' },
      desc: { fa: 'ابزار کلاسیک همراه‌برنامه‌نویسی که با هر مدل سازگار با OpenAI کار می‌کند و تغییرات را خودکار ثبت می‌کند.', en: 'The classic pair-programming tool that works with any OpenAI-compatible model and auto-commits changes.' },
      install: 'python -m pip install aider-chat', url: 'https://aider.chat',
      cfg: { title: ['اتصال به API Router', 'Connect to API Router'], code: 'export OPENAI_API_BASE=ORIGIN/v1\nexport OPENAI_API_KEY=sk-gp-YOUR-KEY\naider --model gpt-4o' },
    },
    {
      name: 'Cursor', vendor: 'Cursor', initials: 'CU', types: ['ide'],
      short: { fa: 'محبوب‌ترین ویرایشگر هوشمند برای کدنویسی با هوش مصنوعی.', en: 'The most popular AI-first code editor.' },
      desc: { fa: 'ویرایشگر مبتنی بر VS Code با دستیار داخلی؛ در تنظیمات مدل‌ها می‌توان OpenAI سفارشی تعریف کرد.', en: 'A VS Code-based editor with a built-in agent; define a custom OpenAI provider in the Models settings.' },
      install: '—', url: 'https://cursor.com/download',
      cfg: { title: ['اتصال به API Router', 'Connect to API Router'], code: 'Settings → Models → OpenAI API Key:\n  API Key:  sk-gp-YOUR-KEY\n  Base URL: ORIGIN/v1\n(enable the "Override Base URL" option)' },
    },
    {
      name: 'Windsurf', vendor: 'Codeium', initials: 'WS', types: ['ide'],
      short: { fa: 'ویرایشگر هوشمند با دستیار Cascade.', en: 'AI-first editor with the Cascade agent.' },
      desc: { fa: 'ویرایشگر هوش‌محور با دستیار Cascade؛ مدل OpenAI سفارشی از تنظیمات مدل‌ها قابل تعریف است.', en: 'An AI-first editor with the Cascade agent; a custom OpenAI model can be added in the Models settings.' },
      install: '—', url: 'https://windsurf.com/download',
    },
    {
      name: 'Cline', vendor: 'OpenSource', initials: 'CL', types: ['ext'],
      short: { fa: 'دستیار VS Code که خودش فایل می‌سازد، ترمینال می‌زند و اشکال‌زدایی می‌کند.', en: 'VS Code agent that creates files, runs terminals and debugs on its own.' },
      desc: { fa: 'افزونهٔ محبوب VS Code؛ در تنظیمات، سرویس‌دهنده را روی «OpenAI Compatible» بگذارید و آدرس پایه و کلید را وارد کنید.', en: 'Popular VS Code extension; set the API provider to "OpenAI Compatible" and enter the base URL and key.' },
      install: '—', url: 'https://marketplace.visualstudio.com/items?itemName=saoudrizwan.claude-dev',
      cfg: { title: ['اتصال به API Router', 'Connect to API Router'], code: 'API Provider: OpenAI Compatible\nBase URL:    ORIGIN/v1\nAPI Key:     sk-gp-YOUR-KEY\nModel ID:    gpt-4o' },
    },
    {
      name: 'Roo Code', vendor: 'OpenSource', initials: 'RC', types: ['ext'],
      short: { fa: 'نسخهٔ قدرتمند Cline با حالت‌های دستیارِ بیشتر.', en: 'A powerful Cline fork with more agent modes.' },
      desc: { fa: 'افزونهٔ VS Code با حالت‌های معمار/کدنویس/پرسش؛ مثل Cline از هر نشانیِ سازگار با OpenAI پشتیبانی می‌کند.', en: 'VS Code extension with Architect/Code/Ask modes; like Cline it accepts any OpenAI-compatible endpoint.' },
      install: '—', url: 'https://roocode.com',
      cfg: { title: ['اتصال به API Router', 'Connect to API Router'], code: 'API Provider: OpenAI Compatible\nBase URL:    ORIGIN/v1\nAPI Key:     sk-gp-YOUR-KEY' },
    },
    {
      name: 'Continue', vendor: 'OpenSource', initials: 'CT', types: ['ext'],
      short: { fa: 'همراه متن‌باز برای VS Code و JetBrains.', en: 'Open-source assistant for VS Code and JetBrains.' },
      desc: { fa: 'افزونهٔ کدنویسی متن‌باز؛ در فایل پیکربندی، هر سرویس‌دهندهٔ سفارشی با آدرس پایه تعریف می‌شود.', en: 'Open-source coding extension; define any custom provider with a base URL in its config file.' },
      install: '—', url: 'https://continue.dev',
      cfg: { title: ['اتصال به API Router (config.yaml)', 'Connect to API Router (config.yaml)'], code: 'models:\n  - name: API Router\n    provider: openai\n    model: gpt-4o\n    apiBase: ORIGIN/v1\n    apiKey: sk-gp-YOUR-KEY' },
    },
    {
      name: 'LibreChat', vendor: 'OpenSource', initials: 'LC', types: ['app'],
      short: { fa: 'چت‌بات چندکاربرهٔ متن‌باز با ظاهر ChatGPT.', en: 'Open-source multi-user chat app with a ChatGPT look.' },
      desc: { fa: 'رابط گفتگوی کامل برای میزبانی شخصی؛ در فایل پیکربندی، یک نشانی سفارشی تعریف کنید.', en: 'A full chat UI for self-hosting; define a custom endpoint in its YAML config.' },
      install: '—', url: 'https://github.com/danny-avila/LibreChat',
      cfg: { title: ['اتصال به API Router (librechat.yaml)', 'Connect to API Router (librechat.yaml)'], code: 'endpoints:\n  custom:\n    - name: API Router\n      apiKey: sk-gp-YOUR-KEY\n      baseURL: ORIGIN/v1\n      models:\n        default: [gpt-4o, claude-sonnet-4-5]' },
    },
    {
      name: 'ChatBox', vendor: 'ChatboxAI', initials: 'CB', types: ['app'],
      short: { fa: 'اپ دسکتاپ و موبایل برای گفتگو با هر مدل.', en: 'Desktop and mobile app to chat with any model.' },
      desc: { fa: 'نرم‌افزار چندسکوییِ سبک؛ در تنظیمات، سرویس‌دهنده را OpenAI API بگذارید و نشانی میزبان را وارد کنید.', en: 'Lightweight cross-platform client; set the provider to OpenAI API and enter the API host.' },
      install: '—', url: 'https://chatboxai.app',
      cfg: { title: ['اتصال به API Router', 'Connect to API Router'], code: 'Settings → Model Provider → OpenAI API\n  API Host: ORIGIN/v1\n  API Key:  sk-gp-YOUR-KEY' },
    },
    {
      name: 'SillyTavern', vendor: 'OpenSource', initials: 'ST', types: ['app'],
      short: { fa: 'رابط پیشرفتهٔ گفتگو برای کاربران حرفه‌ای.', en: 'Advanced chat front end for power users.' },
      desc: { fa: 'نرم‌افزار قدرتمند شخصی‌سازی شخصیت‌ها؛ از نشانی‌های سفارشیِ سازگار با OpenAI پشتیبانی می‌کند.', en: 'A powerful character-customization front end; supports custom OpenAI-compatible endpoints.' },
      install: '—', url: 'https://github.com/SillyTavern/SillyTavern',
      cfg: { title: ['اتصال به API Router', 'Connect to API Router'], code: 'API → Text Completion → Custom (OpenAI-compatible)\n  Endpoint: ORIGIN/v1/chat/completions\n  API Key:  sk-gp-YOUR-KEY' },
    },
  ];

  function viewTools(app) {
    app.innerHTML = `<div class="wrap fade-in">
      <div class="sec-head"><div class="sec-title"><span class="hash">#</span> ${t('tools.title')}</div>
        <div class="sec-sub">${t('tools.sub')}</div></div>
      <div class="tool-grid">
        ${TOOLS.map((x, i) => `
        <div class="card tool">
          <div class="tool-top"><div class="tool-logo">${esc(x.initials)}</div>
            <div><h3>${esc(x.name)}</h3><div class="vendor">${esc(x.vendor)}</div></div></div>
          <p>${esc(x.desc[LANG])}</p>
          <div class="badges">${x.types.map(y => `<span class="badge ${esc(y)}">${t('badge.' + y)}</span>`).join('')}</div>
          <div class="install"><code>${esc(x.install)}</code><button data-copy-text="${esc(x.install)}" title="${t('ui.copy')}">${IC.copy}</button></div>
          <div class="tool-acts">
            <a class="btn small" href="${esc(x.url)}" target="_blank" rel="noopener">${IC.download} ${t('tools.official')}</a>
            ${x.cfg ? `<button class="btn small ghost cfg-btn" data-cfg="${i}">${t('tools.connect')}</button>` : ''}
          </div>
          ${x.cfg ? `<div class="cfg" data-cfg-open="${i}"><pre>${esc(withKey(x.cfg.code))}</pre></div>` : ''}
        </div>`).join('')}
      </div>
    </div>`;
    $$('.cfg-btn').forEach(b => b.addEventListener('click', () => {
      const p = $(`[data-cfg-open="${b.dataset.cfg}"]`);
      if (p) p.classList.toggle('open');
    }));
  }

  /* ---------- docs ---------- */
  function viewDocs(app) {
    const q = s => withKey(s);
    const SEC = ['start', 'baseurl', 'endpoints', 'samples', 'smart', 'clients', 'build', 'free', 'errors', 'limits', 'faq'];
    const baseBox = L => `<div class="hero-base docs-base"><span class="lbl">${esc(V1)}</span><button data-copy-text="${esc(V1)}">${IC.copy} ${t('ui.copy')}</button></div>`;
    const repoCard = L => `<div class="repo-card mono" data-copy-text="${GITHUB_URL}" title="${t('ui.clickCopy')}">${IC.github}<span>${GITHUB_URL.replace('https://', '')}</span>${IC.copy}</div>`;
    const blk = {
      fa: {
        start: [
          '<p>سه قدم تا نخستین درخواست:</p>',
          '<ol><li><b>کلید بگیرید</b> — کلید <code>sk-gp-…</code> را از مدیر همین سرویس بگیرید.</li>'
          + '<li><b>آدرس پایه</b> را در اپلیکیشن یا ابزار توسعه بگذارید: <code>' + esc(V1) + '</code></li>'
          + '<li><b>درخواست بزنید</b> — دقیقاً مثل OpenAI:</li></ol>',
          codeBlock([{ label: 'curl', code: q('curl ORIGIN/v1/chat/completions \\\n  -H "Authorization: Bearer sk-gp-YOUR-KEY" \\\n  -H "Content-Type: application/json" \\\n  -d \'{\n    "model": "gpt-4o",\n    "messages": [{ "role": "user", "content": "سلام! خودت را معرفی کن" }]\n  }\'') }]),
          '<div class="callout"><span class="t">تازه شروع می‌کنید؟</span><br/>نمونه‌کد کامل Python و Node.js و curl در بخش «نمونه‌کدها» همین صفحه آمده است.</div>',
        ],
        baseurl: [
          '<p>آدرس پایهٔ همهٔ فراخوانی‌ها همین است و کلید را با هدر <code dir="ltr">Authorization: Bearer</code> یا <code dir="ltr">x-api-key</code> می‌فرستید:</p>',
          baseBox('fa'),
          codeBlock([{ label: 'هدرها', code: q('Authorization: Bearer sk-gp-YOUR-KEY\n# یا\nx-api-key: sk-gp-YOUR-KEY') }]),
          '<div class="callout"><span class="t">نکته</span><br/>اگر از ابزار توسعهٔ رسمی OpenAI استفاده می‌کنید فقط <b>base_url</b> و <b>api_key</b> را عوض کنید؛ بقیهٔ قابلیت‌ها (پاسخ جریانی، ابزارها، تصویر و…) دست‌نخورده کار می‌کنند.</div>',
        ],
        endpoints: [
          '<div class="tbl-scroll"><table class="tbl"><tr><th>متد</th><th>مسیر</th><th>توضیح</th></tr>'
          + [['POST', '/v1/chat/completions', 'گفتگو — فرمت OpenAI (پشتیبانی پاسخ جریانی و ابزار)'],
             ['GET', '/v1/models', 'فهرست مدل‌های موجود'],
             ['POST', '/v1/embeddings', 'برداری‌سازی متن'],
             ['POST', '/v1/images/generations', 'تولید تصویر'],
             ['POST', '/v1/audio/speech', 'تبدیل متن به گفتار'],
             ['POST', '/v1/audio/transcriptions', 'تبدیل گفتار به متن'],
             ['POST', '/v1/responses', 'مسیر Responses (فرمت جدید OpenAI)'],
             ['POST', '/v1/messages', 'فرمت Anthropic Messages'],
             ['POST', '/v1beta/models/{m}:generateContent', 'فرمت بومی Gemini (+ استریم و شمارش توکن)'],
             ['هر دو', '/openai/* · /anthropic/* · /gemini/*', 'پیشوند اختیاری برای تفکیک فرمت‌ها']]
            .map(r => `<tr><td><b>${r[0]}</b></td><td><code>${esc(r[1])}</code></td><td>${r[2]}</td></tr>`).join('') + '</table></div>',
        ],
        samples: [
          '<h3>گفتگوی ساده</h3>',
          codeBlock([
            { label: 'Python', code: q('from openai import OpenAI\n\nclient = OpenAI(base_url="ORIGIN/v1", api_key="sk-gp-YOUR-KEY")\nresp = client.chat.completions.create(\n    model="gpt-4o",\n    messages=[{"role": "user", "content": "سلام! یک شعر کوتاه بگو"}],\n)\nprint(resp.choices[0].message.content)') },
            { label: 'Node.js', code: q('import OpenAI from "openai";\n\nconst client = new OpenAI({ baseURL: "ORIGIN/v1", apiKey: "sk-gp-YOUR-KEY" });\nconst r = await client.chat.completions.create({\n  model: "gpt-4o",\n  messages: [{ role: "user", content: "سلام! یک شعر کوتاه بگو" }],\n});\nconsole.log(r.choices[0].message.content);') },
            { label: 'curl', code: q('curl ORIGIN/v1/chat/completions \\\n  -H "Authorization: Bearer sk-gp-YOUR-KEY" \\\n  -H "Content-Type: application/json" \\\n  -d \'{"model":"gpt-4o","messages":[{"role":"user","content":"سلام"}]}\'' ) },
          ]),
          '<h3>پاسخ جریانی (SSE)</h3>',
          codeBlock([
            { label: 'Python', code: q('stream = client.chat.completions.create(\n    model="gpt-4o",\n    messages=[{"role": "user", "content": "یک داستان کوتاه تعریف کن"}],\n    stream=True,\n)\nfor chunk in stream:\n    delta = chunk.choices[0].delta.content or ""\n    print(delta, end="", flush=True)') },
            { label: 'curl', code: q('curl -N ORIGIN/v1/chat/completions \\\n  -H "Authorization: Bearer sk-gp-YOUR-KEY" \\\n  -H "Content-Type: application/json" \\\n  -d \'{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"سلام"}]}\'' ) },
          ]),
          '<h3>با فرمت Anthropic</h3>',
          codeBlock([
            { label: 'Python', code: q('from anthropic import Anthropic\n\nclient = Anthropic(base_url="ORIGIN", api_key="sk-gp-YOUR-KEY")\nmsg = client.messages.create(\n    model="claude-sonnet-4-5",\n    max_tokens=512,\n    messages=[{"role": "user", "content": "سلام!"}],\n)\nprint(msg.content[0].text)') },
          ]),
        ],
        smart: [
          '<p>مسیریاب هر درخواست را پیش از ارسال تحلیل می‌کند و اگر مدل درخواستی قابلیت لازم را نداشته باشد، در کسری از ثانیه مدل مناسبی را جایگزین می‌کند:</p>',
          '<div class="tbl-scroll"><table class="tbl"><tr><th>وقتی درخواست…</th><th>مسیریاب خودکار…</th></tr>'
          + [['در گفتگو <b>تصویر</b> دارد', 'مدل <b>بینایی</b> را (اگر مدل فعلی بینایی نداشته باشد) به کار می‌گیرد'],
             ['ابزار <code>web_search</code> یا <code>web_search_options</code> دارد', 'مدل <b>جست‌وجوی وب</b> (مانند sonar / search-preview) را فعال می‌کند'],
             ['<b>صدا</b> در پیام‌هاست یا خروجی صوتی می‌خواهد', 'مدل <b>گفتگوی صوتی</b> را انتخاب می‌کند'],
             ['روی <code>/v1/embeddings</code> با مدل گفتگو صدا زده می‌شود', 'به بهترین مدل <b>برداری‌سازی</b> تعویض می‌شود']]
            .map(r => `<tr><td>${r[0]}</td><td>${r[1]}</td></tr>`).join('') + '</table></div>',
          '<p>هر تعویض در هدر پاسخ هم دیده می‌شود: <code dir="ltr">X-API-Panel-Swap</code> و <code dir="ltr">X-API-Panel-Swap-Reason</code>؛ و در گزارش‌های پنل با برچسب قابلیت ثبت می‌شود. این رفتار از تنظیمات پنل قابل خاموش‌کردن است.</p>',
        ],
        clients: [
          '<p>هر ابزاری که OpenAI (یا Anthropic/Gemini) را می‌شناسد وصل می‌شود؛ فهرست کامل ابزارها به‌همراه تنظیمات دقیق هرکدام:</p>',
          '<p style="margin-top:10px"><a class="btn" href="#/tools">' + IC.term + ' صفحهٔ ابزارها و دستیارهای کدنویسی</a></p>',
        ],
        build: [
          '<p>تمام سورس این پلتفرم متن‌باز است و در گیت‌هاب قرار دارد:</p>',
          repoCard('fa'),
          '<p>با این سورس می‌توانید دروازهٔ اختصاصی خودتان را بسازید — با دامنهٔ خودتان و مدل‌ها و کلیدهای خودتان:</p>',
          '<h3>روش ابری — Cloudflare Workers (رایگان، بدون ترمینال)</h3>',
          '<ol><li>در گیت‌هاب روی <b>Code → Download ZIP</b> بزنید و فایل <code>cloudflare/worker.js</code> را باز کنید (یا کل سورس را clone کنید).</li>'
          + '<li>در پیشخوان Cloudflare یک <b>Worker</b> جدید بسازید و محتوای فایل را در ویرایشگر جای‌گذاری و ذخیره کنید.</li>'
          + '<li>یک <b>پایگاه‌دادهٔ D1</b> بسازید و با نام <code>DB</code> به Worker متصل کنید؛ اتصال <code>AI</code> را هم برای مدل‌های رایگان Cloudflare اضافه کنید.</li>'
          + '<li>دامنهٔ خود را در بخش <b>Custom Domains</b> وصل کنید.</li>'
          + '<li>نشانی <code dir="ltr">دامنه‌شما/#Admin</code> را باز کنید، رمز پنل را بسازید و سرویس‌ها و کلیدهایتان را اضافه کنید.</li></ol>',
          '<h3>روش سرور/شخصی — Node.js (یک دستور)</h3>',
          '<ol><li>پوشهٔ <code>node/</code> را روی سرور یا سیستم خودتان قرار دهید (نیازمند Node.js 22+).</li>'
          + '<li>اجرای <code>node server.js</code> — سرویس روی درگاه ۸۷۸۷ بالا می‌آید (با متغیر محیطی <code>PORT</code> قابل تغییر است).</li>'
          + '<li>همان پنل، همان API و همان سایت عمومی — روی زیرساخت خودتان.</li></ol>',
          '<div class="callout"><span class="t">نکته</span><br/>هر دو نسخه دقیقاً یک موتور و یک پنل دارند؛ داده‌ها در نسخهٔ ابری در D1 و در نسخهٔ Node در یک فایل SQLite ذخیره می‌شوند.</div>',
        ],
        free: [
          '<p>این دروازه بدون هیچ کلیدی هم کار می‌کند — دو نوع کانال رایگان دارد:</p>',
          '<ul><li><b>مدل‌های بدون کلید (Pollinations)</b> — مانند <code>openai</code> و <code>openai-fast</code>؛ خودکار اضافه می‌شوند و از مسیر عمومی <code dir="ltr">/api/playground/chat</code> هم قابل فراخوانی‌اند.</li>'
          + '<li><b>Cloudflare Workers AI</b> — اگر اتصال <code>AI</code> را به Worker اضافه کنید، همهٔ مدل‌های <code dir="ltr">@cf/…</code> (Llama، Gemma، Qwen، Whisper و…) خودکار به فهرست اضافه می‌شوند؛ داخل همان Worker اجرا می‌شوند و کلیدی نمی‌خواهند.</li></ul>',
          '<p>مدیر سرویس می‌تواند این کانال‌ها را در پنل روشن/خاموش کند و برایشان وزن و اولویت تعیین کند.</p>',
        ],
        errors: [
          '<div class="tbl-scroll"><table class="tbl"><tr><th>کد</th><th>معنی</th><th>چه کنم؟</th></tr>'
          + [['401', 'کلید نامعتبر', 'کلید را دقیق کپی کنید یا کلید جدید بگیرید'],
             ['402', 'سهمیهٔ دلاری کلید تمام شده', 'از مدیر بخواهید شارژ کند یا کلید دیگری بگیرید'],
             ['403', 'کلید غیرفعال/منقضی است یا مدل مجاز نیست', 'مدل‌های مجاز همان کلید را در <a href="#/models" style="color:var(--acc2)">مدل‌ها</a> ببینید'],
             ['404', 'مدل در هیچ کانال فعالی نیست', 'نام مدل را بررسی کنید (GET /v1/models)'],
             ['429', 'محدودیت نرخ (RPM) یا سهمیهٔ درخواست', 'کمی صبر کنید و درخواست‌ها را کم‌تر و با فاصله بفرستید'],
             ['500/502', 'خطای سرویس بالادست', 'معمولاً گذراست؛ مسیریاب خودش کانال بعدی را امتحان می‌کند']]
            .map(r => `<tr><td><b>${r[0]}</b></td><td>${r[1]}</td><td>${r[2]}</td></tr>`).join('') + '</table></div>',
        ],
        limits: [
          '<p>هر کلید می‌تواند این محدودیت‌ها را داشته باشد (از طرف مدیر سرویس تعیین می‌شود):</p>',
          '<ul><li><b>سهمیهٔ دلاری (USD)</b> — مجموع هزینه بر پایهٔ قیمت هر مدل</li>'
          + '<li><b>سهمیهٔ توکن و تعداد درخواست</b></li>'
          + '<li><b>محدودیت نرخ (RPM)</b> — بیشینهٔ درخواست در دقیقه</li>'
          + '<li><b>محدودیت مدل</b> — با الگو (مانند <code>claude-*</code>) یا نام دقیق</li></ul>',
        ],
        faq: [
          '<ul><li><b>چه مدل‌هایی دارید؟</b> فهرست زنده با دسته‌بندی قابلیت‌ها در <a href="#/models" style="color:var(--acc2)">صفحهٔ مدل‌ها</a> یا با <code dir="ltr">GET /v1/models</code>.</li>'
          + '<li><b>پاسخ جریانی دارید؟</b> بله؛ استاندارد SSE مثل خود OpenAI.</li>'
          + '<li><b>ابزار (function calling) و تصویر؟</b> بله؛ تبدیل قالب میان همهٔ پروتکل‌ها خودکار انجام می‌شود.</li>'
          + '<li><b>اگر وسط کار به قابلیت جدیدی نیاز شود؟</b> مسیریاب خودش تشخیص می‌دهد و مدل مناسب را همان لحظه به کار می‌گیرد (بخش مسیریابی هوشمند).</li>'
          + '<li><b>اپ‌هایی مثل ChatBox یا LibreChat؟</b> فقط آدرس پایه و کلید را در تنظیماتشان بگذارید — راهنمای هر اپ در <a href="#/tools" style="color:var(--acc2)">ابزارها</a>.</li>'
          + '<li><b>روی سرور خودم هم می‌شود؟</b> بله؛ تمام سورس در <a href="' + GITHUB_URL + '" target="_blank" rel="noopener" style="color:var(--acc2)">گیت‌هاب</a> است و نسخهٔ Node.js با یک دستور اجرا می‌شود.</li></ul>',
        ],
      },
      en: {
        start: [
          '<p>Three steps to your first request:</p>',
          '<ol><li><b>Get a key</b> — ask this deployment\'s admin for an <code>sk-gp-…</code> key.</li>'
          + '<li><b>Set the base URL</b> in your app or SDK: <code>' + esc(V1) + '</code></li>'
          + '<li><b>Make the request</b> — exactly like OpenAI:</li></ol>',
          codeBlock([{ label: 'curl', code: q('curl ORIGIN/v1/chat/completions \\\n  -H "Authorization: Bearer sk-gp-YOUR-KEY" \\\n  -H "Content-Type: application/json" \\\n  -d \'{\n    "model": "gpt-4o",\n    "messages": [{ "role": "user", "content": "Introduce yourself" }]\n  }\'') }]),
          '<div class="callout"><span class="t">Just getting started?</span><br/>Full Python, Node.js and curl samples are in the "Sample code" section below.</div>',
        ],
        baseurl: [
          '<p>This is the base URL for every call; send the key with an <code dir="ltr">Authorization: Bearer</code> or <code dir="ltr">x-api-key</code> header:</p>',
          baseBox('en'),
          codeBlock([{ label: 'Headers', code: q('Authorization: Bearer sk-gp-YOUR-KEY\n# or\nx-api-key: sk-gp-YOUR-KEY') }]),
          '<div class="callout"><span class="t">Note</span><br/>With the official OpenAI SDK you only change <b>base_url</b> and <b>api_key</b>; everything else (streaming, tools, images, …) keeps working untouched.</div>',
        ],
        endpoints: [
          '<div class="tbl-scroll"><table class="tbl"><tr><th>Method</th><th>Path</th><th>Description</th></tr>'
          + [['POST', '/v1/chat/completions', 'Chat — OpenAI format (streaming and tool use)'],
             ['GET', '/v1/models', 'List available models'],
             ['POST', '/v1/embeddings', 'Text embeddings'],
             ['POST', '/v1/images/generations', 'Image generation'],
             ['POST', '/v1/audio/speech', 'Text to speech'],
             ['POST', '/v1/audio/transcriptions', 'Speech to text'],
             ['POST', '/v1/responses', 'Responses endpoint (new OpenAI format)'],
             ['POST', '/v1/messages', 'Anthropic Messages format'],
             ['POST', '/v1beta/models/{m}:generateContent', 'Native Gemini format (+ stream and countTokens)'],
             ['both', '/openai/* · /anthropic/* · /gemini/*', 'Optional prefixes to separate formats']]
            .map(r => `<tr><td><b>${r[0]}</b></td><td><code>${esc(r[1])}</code></td><td>${r[2]}</td></tr>`).join('') + '</table></div>',
        ],
        samples: [
          '<h3>Simple chat</h3>',
          codeBlock([
            { label: 'Python', code: q('from openai import OpenAI\n\nclient = OpenAI(base_url="ORIGIN/v1", api_key="sk-gp-YOUR-KEY")\nresp = client.chat.completions.create(\n    model="gpt-4o",\n    messages=[{"role": "user", "content": "Tell me a short poem"}],\n)\nprint(resp.choices[0].message.content)') },
            { label: 'Node.js', code: q('import OpenAI from "openai";\n\nconst client = new OpenAI({ baseURL: "ORIGIN/v1", apiKey: "sk-gp-YOUR-KEY" });\nconst r = await client.chat.completions.create({\n  model: "gpt-4o",\n  messages: [{ role: "user", content: "Tell me a short poem" }],\n});\nconsole.log(r.choices[0].message.content);') },
            { label: 'curl', code: q('curl ORIGIN/v1/chat/completions \\\n  -H "Authorization: Bearer sk-gp-YOUR-KEY" \\\n  -H "Content-Type: application/json" \\\n  -d \'{"model":"gpt-4o","messages":[{"role":"user","content":"Hi"}]}\'' ) },
          ]),
          '<h3>Streaming (SSE)</h3>',
          codeBlock([
            { label: 'Python', code: q('stream = client.chat.completions.create(\n    model="gpt-4o",\n    messages=[{"role": "user", "content": "Tell me a short story"}],\n    stream=True,\n)\nfor chunk in stream:\n    delta = chunk.choices[0].delta.content or ""\n    print(delta, end="", flush=True)') },
            { label: 'curl', code: q('curl -N ORIGIN/v1/chat/completions \\\n  -H "Authorization: Bearer sk-gp-YOUR-KEY" \\\n  -H "Content-Type: application/json" \\\n  -d \'{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"Hi"}]}\'' ) },
          ]),
          '<h3>Anthropic format</h3>',
          codeBlock([
            { label: 'Python', code: q('from anthropic import Anthropic\n\nclient = Anthropic(base_url="ORIGIN", api_key="sk-gp-YOUR-KEY")\nmsg = client.messages.create(\n    model="claude-sonnet-4-5",\n    max_tokens=512,\n    messages=[{"role": "user", "content": "Hello!"}],\n)\nprint(msg.content[0].text)') },
          ]),
        ],
        smart: [
          '<p>The router inspects every request before sending it and, if the requested model lacks a needed capability, swaps in a suitable one within a fraction of a second:</p>',
          '<div class="tbl-scroll"><table class="tbl"><tr><th>When the request…</th><th>The router automatically…</th></tr>'
          + [['contains an <b>image</b> in the chat', 'brings in a <b>vision</b> model (if the current one has none)'],
             ['has a <code>web_search</code> tool or <code>web_search_options</code>', 'activates a <b>web search</b> model (e.g. sonar / search-preview)'],
             ['carries <b>audio</b> or asks for audio output', 'selects a <b>voice chat</b> model'],
             ['hits <code>/v1/embeddings</code> with a chat model', 'switches to the best <b>embedding</b> model']]
            .map(r => `<tr><td>${r[0]}</td><td>${r[1]}</td></tr>`).join('') + '</table></div>',
          '<p>Every swap is visible in the response headers <code dir="ltr">X-API-Panel-Swap</code> and <code dir="ltr">X-API-Panel-Swap-Reason</code>, and is tagged in the panel logs. This behavior can be turned off in the panel settings.</p>',
        ],
        clients: [
          '<p>Any tool that speaks OpenAI (or Anthropic/Gemini) plugs right in; the full list with exact settings for each one:</p>',
          '<p style="margin-top:10px"><a class="btn" href="#/tools">' + IC.term + ' Tools & coding agents</a></p>',
        ],
        build: [
          '<p>The whole platform is open source and lives on GitHub:</p>',
          repoCard('en'),
          '<p>Use the source to build your own gateway — your domain, your models, your keys:</p>',
          '<h3>Cloud route — Cloudflare Workers (free, no terminal)</h3>',
          '<ol><li>On GitHub click <b>Code → Download ZIP</b> and open <code>cloudflare/worker.js</code> (or clone the repo).</li>'
          + '<li>In the Cloudflare dashboard create a new <b>Worker</b>, paste the file contents and save.</li>'
          + '<li>Create a <b>D1 database</b> and bind it to the Worker as <code>DB</code>; also add the <code>AI</code> binding for the free Cloudflare models.</li>'
          + '<li>Attach your domain under <b>Custom Domains</b>.</li>'
          + '<li>Open <code dir="ltr">your-domain/#Admin</code>, set the panel password, then add your providers and keys.</li></ol>',
          '<h3>Server route — Node.js (one command)</h3>',
          '<ol><li>Copy the <code>node/</code> folder to your server or machine (requires Node.js 22+).</li>'
          + '<li>Run <code>node server.js</code> — the service starts on port 8787 (change it with the <code>PORT</code> env var).</li>'
          + '<li>Same panel, same API, same public site — on your own infrastructure.</li></ol>',
          '<div class="callout"><span class="t">Note</span><br/>Both versions share the exact same engine and panel; the cloud one stores data in D1, the Node one in a single SQLite file.</div>',
        ],
        free: [
          '<p>The gateway works without any key too — it has two kinds of free channels:</p>',
          '<ul><li><b>Keyless models (Pollinations)</b> — like <code>openai</code> and <code>openai-fast</code>; added automatically and also callable via the public <code dir="ltr">/api/playground/chat</code> route.</li>'
          + '<li><b>Cloudflare Workers AI</b> — add the <code>AI</code> binding to your Worker and every <code dir="ltr">@cf/…</code> model (Llama, Gemma, Qwen, Whisper, …) joins the list automatically; they run inside the same Worker and need no key.</li></ul>',
          '<p>The admin can toggle these channels in the panel and set their weight and priority.</p>',
        ],
        errors: [
          '<div class="tbl-scroll"><table class="tbl"><tr><th>Code</th><th>Meaning</th><th>What to do</th></tr>'
          + [['401', 'Invalid key', 'Copy the key carefully or get a new one'],
             ['402', 'Key dollar quota exhausted', 'Ask the admin to top it up, or get another key'],
             ['403', 'Key disabled/expired or model not allowed', 'Check the allowed models for your key on the <a href="#/models" style="color:var(--acc2)">Models</a> page'],
             ['404', 'Model not on any active channel', 'Check the model name (GET /v1/models)'],
             ['429', 'Rate limit (RPM) or request quota', 'Wait a bit and send fewer, spaced-out requests'],
             ['500/502', 'Upstream service error', 'Usually transient; the router tries the next channel itself']]
            .map(r => `<tr><td><b>${r[0]}</b></td><td>${r[1]}</td><td>${r[2]}</td></tr>`).join('') + '</table></div>',
        ],
        limits: [
          '<p>Every key can carry these limits (set by the service admin):</p>',
          '<ul><li><b>Dollar quota (USD)</b> — total spend based on each model\'s price</li>'
          + '<li><b>Token and request-count quotas</b></li>'
          + '<li><b>Rate limit (RPM)</b> — max requests per minute</li>'
          + '<li><b>Model restriction</b> — by pattern (e.g. <code>claude-*</code>) or exact name</li></ul>',
        ],
        faq: [
          '<ul><li><b>Which models are available?</b> The live list grouped by capability is on the <a href="#/models" style="color:var(--acc2)">Models</a> page, or call <code dir="ltr">GET /v1/models</code>.</li>'
          + '<li><b>Is streaming supported?</b> Yes; standard SSE just like OpenAI.</li>'
          + '<li><b>Function calling and images?</b> Yes; format conversion between all protocols is automatic.</li>'
          + '<li><b>What if a new capability is needed mid-conversation?</b> The router detects it and brings in the right model on the spot (see Smart routing).</li>'
          + '<li><b>Apps like ChatBox or LibreChat?</b> Just set the base URL and key in their settings — each app\'s guide is on the <a href="#/tools" style="color:var(--acc2)">Tools</a> page.</li>'
          + '<li><b>Can I run it on my own server?</b> Yes; the full source is on <a href="' + GITHUB_URL + '" target="_blank" rel="noopener" style="color:var(--acc2)">GitHub</a> and the Node.js version runs with one command.</li></ul>',
        ],
      },
    };

    app.innerHTML = `<div class="wrap fade-in">
      <div class="sec-head"><div class="sec-title"><span class="hash">#</span> ${t('docs.title')}</div>
        <div class="sec-sub">${t('docs.sub')}</div></div>

      <div class="docs-layout">
        <nav class="docs-toc" id="toc">
          ${SEC.map(id => `<a href="#doc-${id}" data-toc="${id}">${t('docs.sec.' + id)}</a>`).join('')}
        </nav>

        <div class="docs-body">
          <div class="keybox">
            <label>${IC.key} ${t('docs.key')}</label>
            <input id="myKey" placeholder="sk-gp-…" value="${esc(store.get('key'))}" spellcheck="false" />
          </div>

          ${SEC.map((id, i) => `<div class="doc-sec" id="doc-${id}"><h2><span class="n">${nBadge(i + 1)}</span> ${t('docs.sec.' + id)}</h2>${blk[LANG][id].join('')}</div>`).join('')}
        </div>
      </div>
    </div>`;

    $('#myKey').addEventListener('input', e => {
      store.set('key', e.target.value.trim());
      viewDocs(app); /* re-render so all samples pick the new key */
      const el = $('#myKey'); el.focus(); el.setSelectionRange(el.value.length, el.value.length);
    });

    /* toc active state on scroll */
    const sections = $$('.doc-sec');
    const links = $$('#toc a');
    const io = new IntersectionObserver(es => {
      es.forEach(e => { if (e.isIntersecting) links.forEach(l => l.classList.toggle('on', l.dataset.toc === e.target.id.replace('doc-', ''))); });
    }, { rootMargin: '-20% 0px -70% 0px' });
    sections.forEach(s => io.observe(s));
  }

  /* ================= router ================= */
  const ROUTES = {
    '': { view: viewHome, title: 'title.home' },
    'models': { view: viewModels, title: 'title.models' },
    'docs': { view: viewDocs, title: 'title.docs' },
    'tools': { view: viewTools, title: 'title.tools' },
  };

  function route() {
    if (statusTimer) { clearInterval(statusTimer); statusTimer = null; }
    /* admin entrance: #Admin / #admin / #/admin → admin SPA (path /admin stays too) */
    if (/^#\/?admin$/i.test(location.hash)) { location.replace('/admin'); return; }
    let raw = (location.hash || '#/').replace(/^#\/?/, '').split('?')[0].replace(/\/+$/, '');
    /* old bookmarks (playground / leaderboard) land on the docs */
    if (raw === 'playground' || raw === 'leaderboard') { location.replace('#/docs'); return; }
    /* deep links like #doc-build jump straight to the docs section */
    if (raw.startsWith('doc-')) {
      const target = document.getElementById(raw);
      if (target) { target.scrollIntoView({ behavior: 'smooth', block: 'start' }); return; }
    }
    const r = ROUTES[raw] || ROUTES[''];
    document.title = t(r.title) + ' — API Router';
    $$('#nav a').forEach(a => a.classList.toggle('on', a.dataset.route === raw));
    const app = $('#app');
    window.scrollTo(0, 0);
    r.view(app);
    if (raw.startsWith('doc-')) {
      const target = document.getElementById(raw);
      if (target) target.scrollIntoView({ block: 'start' });
    }
  }

  /* ================= global interactions ================= */
  function flash(btn) {
    const old = btn.innerHTML;
    btn.innerHTML = t('ui.copied'); btn.classList.add('done');
    setTimeout(() => { btn.innerHTML = old; btn.classList.remove('done'); }, 1200);
  }
  document.addEventListener('click', e => {
    const cp = e.target.closest('[data-copy-text]');
    if (cp) {
      const txt = cp.dataset.copyText;
      (navigator.clipboard ? navigator.clipboard.writeText(txt) : Promise.reject())
        .then(() => flash(cp)).catch(() => {
          const ta = document.createElement('textarea'); ta.value = txt; document.body.appendChild(ta);
          ta.select(); document.execCommand('copy'); ta.remove(); flash(cp);
        });
      return;
    }
    const cb = e.target.closest('[data-copy]');
    if (cb) {
      const pre = cb.parentElement.querySelector('pre');
      const txt = pre ? pre.textContent : '';
      (navigator.clipboard ? navigator.clipboard.writeText(txt) : Promise.reject())
        .then(() => flash(cb)).catch(() => {
          const ta = document.createElement('textarea'); ta.value = txt; document.body.appendChild(ta);
          ta.select(); document.execCommand('copy'); ta.remove(); flash(cb);
        });
      return;
    }
    const tab = e.target.closest('[data-ct]');
    if (tab) {
      const id = tab.dataset.ct, i = Number(tab.dataset.i);
      $$(`[data-ct="${id}"]`).forEach(b => b.classList.toggle('on', b === tab));
      $$(`[data-pane="${id}"]`).forEach((p, j) => { p.style.display = j === i ? '' : 'none'; });
    }
  });

  /* language toggle + back-to-top */
  const lb = $('#langBtn');
  if (lb) lb.addEventListener('click', () => {
    LANG = LANG === 'fa' ? 'en' : 'fa';
    store.set('lang', LANG);
    applyLang(true);
  });
  const tb = $('#topBtn');
  if (tb) tb.addEventListener('click', () => window.scrollTo({ top: 0, behavior: 'smooth' }));
  window.addEventListener('scroll', () => {
    if (tb) tb.classList.toggle('show', window.scrollY > 600);
  }, { passive: true });

  window.addEventListener('hashchange', route);
  applyLang(false);
  route();
  getStats().then(s => {
    if (s && s.version) { const el = $('#footVer'); if (el) el.textContent = 'v' + s.version; }
  });
})();
