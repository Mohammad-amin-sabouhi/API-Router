# نصب سریع API Router

نصب و اجرای نسخه‌ی Self-host (Node.js) با **یک دستور** — کد از گیت‌هاب استعلام و دانلود می‌شود و نسخه‌ی نصب‌شده در هر اجرا خودش را به‌روز می‌کند.

**پیش‌نیاز:** Node.js نسخه ۲۲.۵ یا بالاتر (توصیه: ۲۴) — [nodejs.org](https://nodejs.org)

---

## نصب با یک دستور

### مک / لینوکس

```bash
curl -fsSL https://raw.githubusercontent.com/Mohammad-amin-sabouhi/API-Router/main/install.sh | bash
```

نصب + اجرای فوری:

```bash
curl -fsSL https://raw.githubusercontent.com/Mohammad-amin-sabouhi/API-Router/main/install.sh | bash -s -- --run
```

### ویندوز (PowerShell)

```powershell
irm https://raw.githubusercontent.com/Mohammad-amin-sabouhi/API-Router/main/install.ps1 | iex
```

نصب + اجرای فوری:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/Mohammad-amin-sabouhi/API-Router/main/install.ps1))) -Run
```

### ویندوز (CMD)

```bat
curl -fsSL https://raw.githubusercontent.com/Mohammad-amin-sabouhi/API-Router/main/install.ps1 -o install.ps1 && powershell -NoProfile -ExecutionPolicy Bypass -File install.ps1
```

---

## این دستور چه کار می‌کند؟

1. از GitHub API آخرین کامیت شاخه‌ی `main` را استعلام می‌گیرد.
2. آرشیو سورس را از GitHub دانلود می‌کند (`codeload.github.com`).
3. فایل‌های نسخه‌ی Node را در پوشه‌ی `./api-router` (یا مسیر دلخواه) نصب می‌کند — اگر نصب قبلی وجود داشته باشد، فایل‌ها را به‌روز می‌کند و **پوشه‌ی `data/` (دیتابیس و تنظیمات) دست‌نخورده می‌ماند**.
4. فایل `.version.json` (نسخه + کامیت نصب‌شده) را می‌نویسد تا به‌روزرسانی‌های بعدی تشخیص داده شوند.
5. دستور اجرا را چاپ می‌کند.

### گزینه‌ها

**مک/لینوکس:**

```bash
curl -fsSL .../install.sh | bash -s -- --dir /opt/api-router --run
# یا با متغیر محیطی:
INSTALL_DIR=/opt/api-router INSTALL_RUN=1 bash install.sh
```

| گزینه | توضیح |
| --- | --- |
| `--dir <path>` | پوشه‌ی نصب (پیش‌فرض: `./api-router`) |
| `--repo <owner/repo>` | ریپوی جایگزین (پیش‌فرض: `Mohammad-amin-sabouhi/API-Router`) |
| `--branch <name>` | شاخه (پیش‌فرض: `main`) |
| `--run` | اجرای سرور بلافاصله بعد از نصب |

**ویندوز (PowerShell):**

```powershell
irm .../install.ps1 -OutFile install.ps1
.\install.ps1 -InstallDir C:\api-router -Run
```

| پارامتر | توضیح |
| --- | --- |
| `-InstallDir <path>` | پوشه‌ی نصب (پیش‌فرض: `.\api-router`) |
| `-Repo <owner/repo>` | ریپوی جایگزین |
| `-Branch <name>` | شاخه (پیش‌فرض: `main`) |
| `-Run` | اجرای سرور بلافاصله بعد از نصب |

> در خود ریپو هم فایل‌های `install.sh`، `install.ps1` و `install-windows.bat` (دابل‌کلیک) موجود است.

---

## اجرا

بعد از نصب سریع، در هر ترمینال جدید کافی است بنویسید:

```bash
api-router
```

این دستور سرور را اجرا می‌کند و پنل مدیریت را در مرورگر باز می‌کند. آرگومان‌ها هم پشتیبانی می‌شوند: `api-router --port 3000`، `api-router --tunnel`، `api-router --no-update` و… . اگر سرور از قبل روی همان پورت در حال اجرا باشد، `api-router` دوباره آن را باز می‌کند (بدون خطای «پورت اشغال است»).

- در مک/لینوکس: `~/.local/bin/api-router` ساخته می‌شود و در صورت نیاز `~/.local/bin` به PATH پوسته‌های `.bashrc` / `.zshrc` / `.profile` اضافه می‌شود.
- در ویندوز: `%LOCALAPPDATA%\api-router\bin\api-router.cmd` (و نسخه‌ی Git Bash) ساخته و به PATH کاربر اضافه می‌شود؛ در ترمینال جدید `api-router` را بنویسید.

روش‌های دستی:

```bash
cd api-router
node server.js            # یا: ./start-macos-linux.sh  /  start-windows.bat
```

- پنل مدیریت: `http://localhost:8787/admin` (آدرس `/` هم مستقیم به پنل هدایت می‌شود)
- تونل Cloudflare: `api-router --tunnel` یا `node server.js --tunnel` (یا `start-windows-tunnel.bat`)

> **سیستم و ایجنت‌ها (فقط نسخه‌ی Node):** بعد از ورود به پنل، صفحه‌ی «سیستم و ایجنت‌ها» ایجنت‌های کدنویسی نصب‌شده (Claude Code، Codex، Cline، opencode، DeepSeek Harness، Hermes، Antigravity) و مدل‌های محلی (Ollama، LM Studio و…) را تشخیص می‌دهد و امکان اتصال یک‌کلیکی آن‌ها به روتر را می‌دهد. جزئیات در [README](README.md#قابلیتهای-جدید-نسخه-۳۲-سیستم-و-ایجنتها).

---

## به‌روزرسانی خودکار

برنامه در **هر بار اجرا** (و هر ۶ ساعت در حین اجرا) نسخه/کامیت جدید را از گیت‌هاب بررسی می‌کند؛ اگر نسخه‌ی جدیدتری موجود باشد:

1. آرشیو جدید را دانلود می‌کند.
2. فایل‌های برنامه را جایگزین می‌کند (پوشه‌ی `data/` و دیتابیس دست‌نخورده می‌ماند).
3. برنامه را خودکار راه‌اندازی مجدد می‌کند (اگر درخواست فعالی در جریان باشد، بعد از پایان آن).

در پنل → **تنظیمات → درباره** می‌توانید وضعیت به‌روزرسانی را ببینید، دستی بررسی کنید، دکمه‌ی «به‌روزرسانی و راه‌اندازی مجدد» را بزنید یا به‌روزرسانی خودکار را خاموش/روشن کنید.

### کنترل دستی

```bash
node server.js --update      # بررسی و نصب به‌روزرسانی، سپس خروج
node server.js --no-update   # اجرا بدون بررسی به‌روزرسانی
```

### متغیرهای محیطی

| متغیر | پیش‌فرض | توضیح |
| --- | --- | --- |
| `UPDATE_CHECK=0` | — | غیرفعال‌کردن کامل بررسی به‌روزرسانی |
| `UPDATE_AUTO=0` | — | فقط بررسی؛ بدون نصب/راه‌اندازی مجدد خودکار |
| `UPDATE_INTERVAL_HOURS` | `6` | فاصله‌ی بررسی دوره‌ای |
| `UPDATE_REPO` | `Mohammad-amin-sabouhi/API-Router` | ریپوی مبدأ به‌روزرسانی |
| `UPDATE_BRANCH` | `main` | شاخه‌ی مبدأ |
| `UPDATE_RESTART=0` | — | اعمال فایل‌ها بدون راه‌اندازی مجدد (مثلاً زیر supervisor) |

> اگر پروکسی دارید، به‌روزرسانی هم از همان `HTTPS_PROXY`/`ALL_PROXY` استفاده می‌کند.

---

## English — Quick install

**Requirements:** Node.js 22.5+ (24 recommended).

**macOS / Linux:**

```bash
curl -fsSL https://raw.githubusercontent.com/Mohammad-amin-sabouhi/API-Router/main/install.sh | bash
# install and run:
curl -fsSL https://raw.githubusercontent.com/Mohammad-amin-sabouhi/API-Router/main/install.sh | bash -s -- --run
```

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/Mohammad-amin-sabouhi/API-Router/main/install.ps1 | iex
```

The installer queries the GitHub API for the latest commit on `main`, downloads the source archive, installs the Node edition into `./api-router` (or `--dir` / `-InstallDir`), preserves `data/`, writes `.version.json`, and installs the `api-router` command on your PATH (`~/.local/bin/api-router` on macOS/Linux, `%LOCALAPPDATA%\api-router\bin\api-router.cmd` on Windows).

After installing, just run:

```bash
api-router
```

It starts the server and opens the admin panel in your browser (arguments pass through: `api-router --port 3000`, `api-router --tunnel`, …). If the panel is already running on that port, it simply opens it again.

**Auto-update:** on every start (and every 6 hours while running) the app checks GitHub; if a newer version/commit exists it downloads the archive, replaces the app files (keeping `data/`), and restarts itself. Manage it in the panel under **Settings → About**, or with `node server.js --update`, `--no-update`, and the `UPDATE_*` environment variables listed above.
