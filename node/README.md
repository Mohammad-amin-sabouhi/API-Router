# API Router — نسخه‌ی Self-host (Node.js)

همان دروازه، روی سرور یا سیستم شخصی شما — بدون هیچ وابستگی npm.

## نصب سریع (یک دستور)

```bash
# مک / لینوکس
curl -fsSL https://raw.githubusercontent.com/Mohammad-amin-sabouhi/API-Router/main/install.sh | bash
# ویندوز (PowerShell)
irm https://raw.githubusercontent.com/Mohammad-amin-sabouhi/API-Router/main/install.ps1 | iex
```

این دستور آخرین نسخه را از گیت‌هاب استعلام و دانلود می‌کند و در `./api-router` نصب می‌کند (داده‌های قبلی حفظ می‌شوند). راهنمای کامل: [INSTALL.md](../INSTALL.md).

## اجرا

بعد از نصب سریع با یک دستور، در هر ترمینال جدید کافی است بنویسید:

```bash
api-router
```

سرور اجرا و پنل مدیریت در مرورگر باز می‌شود. آرگومان‌ها هم پشتیبانی می‌شوند (`api-router --port 3000`، `api-router --tunnel`، `api-router --no-update` و…). اگر سرور از قبل روی همان پورت در حال اجرا باشد، `api-router` همان پنل را باز می‌کند. این دستور در مک/لینوکس در `~/.local/bin/api-router` و در ویندوز در `%LOCALAPPDATA%\api-router\bin\api-router.cmd` نصب و به PATH اضافه می‌شود.

| سیستم | روش |
| --- | --- |
| همه (بعد از نصب سریع) | `api-router` |
| ویندوز | دابل‌کلیک روی `start-windows.bat` |
| ویندوز + تونل Cloudflare | دابل‌کلیک روی `start-windows-tunnel.bat` |
| مک / لینوکس | `./start-macos-linux.sh` (یا `./start-macos-linux.sh --tunnel`) |
| همه | `node server.js` |
| داکر | `docker compose up -d` (از ریشه‌ی پروژه) |

**پیش‌نیاز:** Node.js نسخه ۲۲.۵ یا بالاتر (توصیه: ۲۴) — چون دیتابیس SQLite داخلی Node استفاده می‌شود.

## آدرس‌ها

- پنل مدیریت: `http://localhost:8787/admin` (اولین بار رمز می‌سازد) — آدرس `/` هم مستقیم به همین صفحه هدایت می‌شود (در نسخه‌ی Node صفحه‌ی عمومی سایت نمایش داده نمی‌شود؛ سایت عمومی مخصوص نسخه‌ی Cloudflare Worker است)
- API: `http://localhost:8787/v1/chat/completions`
- سلامت سرویس: `http://localhost:8787/healthz` (شامل وضعیت runtime، تونل و رله)

## آرگومان‌های خط فرمان

```bash
node server.js [--port 8787] [--host 0.0.0.0] [--data ./data]
               [--tunnel] [--tunnel-token <token>] [--open] [--no-proxy]
               [--no-update] [--update]
```

| آرگومان | توضیح |
| --- | --- |
| `-p, --port <n>` | پورت HTTP (پیش‌فرض `8787`) |
| `-H, --host <addr>` | آدرس اتصال (پیش‌فرض `0.0.0.0`) |
| `-d, --data <dir>` | پوشه‌ی داده‌ها (دیتابیس `router.db` + `tunnel.json` + `update.json`) |
| `--tunnel` | شروع تونل Cloudflare روی بوت (حالت سریع `trycloudflare.com`) |
| `--tunnel-token <t>` | توکن تونل نام‌دار Cloudflare (دامنه‌ی ثابت) |
| `--open` | باز کردن پنل در مرورگر پیش‌فرض |
| `--no-proxy` | نادیده‌گرفتن متغیرهای پروکسی محیطی |
| `--no-update` | غیرفعال‌کردن بررسی به‌روزرسانی خودکار |
| `--update` | بررسی GitHub، نصب به‌روزرسانی در صورت وجود و خروج |
| `-v, --version` / `-h, --help` | نسخه / راهنما |

## متغیرهای محیطی

| متغیر | پیش‌فرض | توضیح |
| --- | --- | --- |
| `PORT` | `8787` | پورت |
| `HOST` | `0.0.0.0` | آدرس اتصال؛ برای فقط محلی `127.0.0.1` |
| `DATA_DIR` | `./data` | پوشه‌ی دیتابیس (فایل `router.db`) |
| `ADMIN_PASSWORD` | — | رمز پنل از متغیر محیطی (بجای ذخیره‌شده) |
| `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` / `NO_PROXY` | — | پروکسی بالادست (HTTP CONNECT یا SOCKS5) برای عبور از محدودیت شبکه |
| `TUNNEL` / `TUNNEL_TOKEN` | — | معادل `--tunnel` / `--tunnel-token` |
| `CLOUDFLARED_BIN` | — | مسیر `cloudflared` موجود (در غیر این صورت PATH، `data/bin` یا دانلود خودکار) |
| `RELAY_TOKEN` | — | فعال‌کردن `/api/relay` روی همین Node (برای رله‌کردن به این سرور) |
| `RELAY_ALLOW_PRIVATE` | `0` | `1` = اجازه‌ی رله به آدرس‌های خصوصی/لوکال |
| `UPDATE_CHECK=0` | — | غیرفعال‌کردن کامل بررسی به‌روزرسانی |
| `UPDATE_AUTO=0` | — | فقط بررسی؛ بدون نصب/راه‌اندازی مجدد خودکار |
| `UPDATE_INTERVAL_HOURS` | `6` | فاصله‌ی بررسی دوره‌ای به‌روزرسانی |
| `UPDATE_REPO` / `UPDATE_BRANCH` | `Mohammad-amin-sabouhi/API-Router` / `main` | ریپو و شاخه‌ی مبدأ به‌روزرسانی |
| `UPDATE_RESTART=0` | — | اعمال فایل‌ها بدون راه‌اندازی مجدد (برای supervisor) |
| `OPENCODE_ZEN_BASE` | `https://opencode.ai/zen/v1` | آدرس سرویس opencode Zen برای فهرست مدل‌های رایگان |
| `OLLAMA_HOST` | `http://127.0.0.1:11434` | آدرس سرور Ollama برای تشخیص مدل‌های محلی |
| `CODEX_HOME` / `HERMES_HOME` | `~/.codex` / `~/.hermes` | مسیر جایگزین تنظیمات Codex / Hermes |

نمونه:

```bash
PORT=3000 ADMIN_PASSWORD=MyStrongPass node server.js
HTTPS_PROXY=http://127.0.0.1:10809 node server.js --port 8787
node server.js --tunnel --open
```

## تونل Cloudflare

- **حالت سریع:** `--tunnel` یا دکمه‌ی «شروع تونل» در پنل → صفحه‌ی «کلادفلر». آدرس عمومی `https://….trycloudflare.com` در پنل و لاگ نمایش داده می‌شود.
- **حالت نام‌دار:** تونل را در داشبورد Cloudflare بسازید و توکن آن را در پنل (یا `--tunnel-token` / `TUNNEL_TOKEN`) وارد کنید؛ دامنه‌ی عمومی را هم می‌توانید در فیلد «دامنه عمومی» ثبت کنید.
- اگر `cloudflared` نصب نباشد، پنل دکمه‌ی «دانلود cloudflared» دارد و با فعال بودن «دانلود خودکار» هنگام شروع تونل، باینری مناسب سیستم‌عامل از GitHub دانلود می‌شود.
- تونل به‌صورت پیش‌فرض از **HTTP/2 روی TCP 443** استفاده می‌کند (`--protocol http2`) تا در شبکه‌هایی که QUIC/UDP 7844 را می‌بندند هم وصل شود؛ برای اجبار به QUIC در «آرگومان‌های اضافه» مقدار `--protocol quic` را وارد کنید.
- تونل در صورت قطع شدن، خودکار با backoff دوباره راه‌اندازی می‌شود؛ وضعیت و لاگ آن در پنل دیده می‌شود.

## پروکسی و رله (شبکه‌های محدود)

- **پروکسی:** `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` (پشتیبانی HTTP CONNECT و SOCKS5) — همه‌ی درخواست‌های بالادست از پروکسی عبور می‌کنند. `NO_PROXY` برای استثناها.
- **رله:** یک Worker را با `RELAY_TOKEN` مستقر کنید و در پنل → تنظیمات → «رله و پروکسی خروجی» آدرس Worker و توکن را وارد و «استفاده از رله» را فعال کنید. دکمه‌ی «تست رله» اتصال و توکن را بررسی می‌کند.
- **رله‌کردن به این Node:** با ست‌کردن `RELAY_TOKEN` روی Node، مسیر `/api/relay` روی همین سرور فعال می‌شود (با هدر `X-Relay-Token` یا `Authorization: Bearer`).

## سیستم و ایجنت‌ها (تشخیص ایجنت‌های کدنویسی و مدل‌های محلی)

در پنل → صفحه‌ی **«سیستم و ایجنت‌ها»** (فقط نسخه‌ی Node؛ روی Worker پیام «فقط نسخه‌ی Node» نمایش داده می‌شود):

- **تشخیص ایجنت‌ها:** Claude Code، Codex، Cline، opencode، DeepSeek Harness، Hermes و Antigravity — نصب بودن، پلن/حساب (Max 20x، Pro، Team و…)، ایمیل، مدل پیش‌فرض و پرووایدرهای پیکربندی‌شده.
- **اتصال یک‌کلیکی:** کلیدهای API و پرووایدرهای موجود در فایل‌های تنظیمات ایجنت‌ها (مثل `~/.claude/settings.json`، `~/.codex/auth.json` و `config.toml`، `~/.cline/data/settings/providers.json`، `~/.config/opencode/opencode.json`، `~/.dsh/.credentials.yaml`، `config.yaml` و `.env` هرمس) به روتر اضافه می‌شوند؛ پرووایدر تکراری ساخته نمی‌شود و کلیدها/مدل‌های جدید به همان پرووایدر اضافه می‌شوند.
- **مدل‌های رایگان opencode Zen:** دکمه‌ی «افزودن مدل‌های رایگان» فهرست زنده‌ی `https://opencode.ai/zen/v1/models` را می‌گیرد و پرووایدر `opencode Zen (free)` را با کلید عمومی یا کلید `auth.json` می‌سازد.
- **سرورهای مدل محلی:** Ollama (`11434`)، LM Studio (`1234`)، llama.cpp (`8080`)، vLLM (`8000`)، Jan (`1337`)، GPT4All (`4891`)، KoboldCpp (`5001`) و text-generation-webui (`5000`) بررسی و با یک کلیک به‌عنوان پرووایدر لوکال اضافه می‌شوند.
- **مدل‌های روی دیسک:** Ollama (manifestها)، LM Studio (`.gguf`)، کش HuggingFace و GPT4All.
- **امنیت:** پاسخ اسکن هرگز کلید خام را برنمی‌گرداند؛ پلن‌های فقط-OAuth فقط نمایش داده می‌شوند و توکن OAuth منتقل نمی‌شود.

متغیرهای محیطی مرتبط: `OPENCODE_ZEN_BASE` (تغییر آدرس Zen)، `OLLAMA_HOST` (آدرس Ollama)، `CODEX_HOME`، `HERMES_HOME`، `OLLAMA_MODELS`.

---

## به‌روزرسانی خودکار

- در **هر بار اجرا** (و هر ۶ ساعت در حین اجرا) نسخه/کامیت جدید از GitHub بررسی می‌شود؛ اگر نسخه‌ی جدیدتر باشد، آرشیو دانلود و فایل‌های برنامه جایگزین می‌شوند (پوشه‌ی `data/` دست‌نخورده می‌ماند) و برنامه خودکار راه‌اندازی مجدد می‌شود. اگر درخواستی در جریان باشد، راه‌اندازی مجدد به پایان آن موکول می‌شود.
- در پنل → **تنظیمات → درباره**: نمایش نسخه‌ی فعلی و آخرین نسخه، دکمه‌ی «بررسی به‌روزرسانی»، «به‌روزرسانی و راه‌اندازی مجدد» و کلید خاموش/روشن کردن به‌روزرسانی خودکار.
- کنترل دستی: `node server.js --update` (بررسی و نصب و خروج) و `node server.js --no-update`.
- نسخه‌ی نصب‌شده و کامیت در `.version.json` کنار `server.js` ذخیره می‌شود؛ تنظیمات در `data/update.json`.
- اگر `HTTPS_PROXY`/`ALL_PROXY` ست شده باشد، دانلود به‌روزرسانی هم از همان پروکسی عبور می‌کند.

## نکته‌ها

- **دیتابیس** فایل `data/router.db` است — برای بکاپ فقط همین فایل را کپی کنید.
- **تست سلامت خودکار** و پاکسازی لاگ هر ساعت داخلی اجرا می‌شود (بازه‌ی واقعی از تنظیمات پنل خوانده می‌شود).
- **مدل‌های رایگان**: کانال Pollinations خودکار ساخته می‌شود (بدون کلید). بایندینگ Cloudflare AI روی Node موجود نیست، اما می‌توانید چند اکانت Cloudflare را با `Account ID + API Token` از صفحه‌ی «کلادفلر» اضافه کنید (پرووایدر نوع `cfapi`).
- **ترکیب‌ها، توکن‌سِیور، سبک پاسخ، Hedge و رله** روی Node هم مثل Worker در دسترس‌اند (پنل → ترکیب‌ها / تنظیمات).
- **سیستم و ایجنت‌ها** (تشخیص ایجنت‌های کدنویسی، اتصال یک‌کلیکی، مدل‌های رایگان opencode Zen و مدل‌های محلی) فقط در نسخه‌ی Node فعال است.
- برای دسترسی از بیرون سرور، پورت را در فایروال باز کنید و ترجیحاً پشت Reverse Proxy با HTTPS (مثل Caddy یا Nginx) بگذارید — یا از تونل Cloudflare استفاده کنید.
- `core.js` خروجی بیلد است؛ برای تغییر رفتار، سورس اصلی (`../src` و `../ui`) را ویرایش و `node ../build.js` را اجرا کنید.
- تست‌ها: `node ../test/node_e2e.mjs` (۲۵ مورد)، `node ../test/v3_node.mjs` (۳۲ مورد)، `node ../test/update_tests.mjs` (۳۷ مورد) و `node ../test/agents_tests.mjs` (۴۶ مورد).
