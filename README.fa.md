[English](README.md)

<div align="center">

<img src="img/benc.png" alt="benc logo" width="160" />

# 🔐 benc

**رمزگذاری فایل و پوشه — ساده، بدون وابستگی، یک رمز عبور، یک فایل.**

<i>به‌طور پیش‌فرض باینری · در صورت نیاز متنی/ASCII · همه‌جا</i>

<p>
  <img alt="C99" src="https://img.shields.io/badge/language-C99-2b6cb0?style=for-the-badge&logo=c&logoColor=white" />
  <img alt="no dependencies" src="https://img.shields.io/badge/dependencies-none-38a169?style=for-the-badge" />
  <img alt="platforms" src="https://img.shields.io/badge/platforms-Windows%20·%20macOS%20·%20Linux%20·%20BSD%20·%20Termux-805ad5?style=for-the-badge" />
  <img alt="license" src="https://img.shields.io/badge/license-MIT-718096?style=for-the-badge" />
</p>

<sub>ChaCha20 · HMAC-SHA256 · PBKDF2 · LZMA2 · Zstd — همگی داخل خود پروژه پیاده‌سازی شده‌اند</sub>

</div>

## 🔐 خلاصه فنی

> **benc** یک ابزار خط فرمان C99 بدون وابستگی است که هر فایل یا پوشه‌ای را با یک رمز عبور در یک ظرف (container) قابل حمل رمزگذاری می‌کند (به‌طور پیش‌فرض باینری `.bcb`، در صورت درخواست ASCII `.bct`)، با استفاده از **PBKDF2-HMAC-SHA256 → ChaCha20 → HMAC-SHA256** (رمزگذاری-سپس-MAC) با فشرده‌سازی LZMA2/Zstd، و از **Kyber-768** پس‌کوانتومی با مشتق کلید ترکیبی رمز عبور+KEM از طریق HKDF-SHA256 (فرمت ظرف نسخه 5) پشتیبانی می‌کند. روی **Windows, Linux, macOS و FreeBSD** بدون هیچ وابستگی زمان اجرا ساخته و اجرا می‌شود — پیاده‌سازی مرجع pq-crystals Kyber-768 داخل پروژه vendored شده است.

> 📦 **libbenc یک کتابخانه کاملاً مستقل است.** هر کاری که benc انجام می‌دهد — رمزگذاری، رمزگشایی، فشرده‌سازی، فرمت ظرف، tar و KEM پس‌کوانتومی — در **libbenc**، یک کتابخانه C99 مستقل بدون وابستگی خارجی، قرار دارد. اجرایی `benc` فقط یک لایه CLI نازک روی آن است. شما می‌توانید libbenc را در برنامه‌های C یا C++ خود لینک کنید و از هر قابلیت روی بافرهای RAM و رشته‌ها استفاده کنید، بدون نیاز به CLI. ببینید [🧩 استفاده از libbenc در کد C++ خود](#using-libbenc) و [📚 مرجع API libbenc](#libbenc-api).

---

## 📖 فهرست مطالب

- [✨ benc چیست؟](#what-is-benc)
- [⚡ شروع سریع](#quick-start)
- [🧭 استفاده](#usage)
- [🔑 رمزهای عبور و stdin](#passwords-stdin)
- [🗜️ فشرده‌سازی و پوشه‌ها](#compression-directories)
- [📜 فرمت ظرف](#container-format)
- [🌌 ظرف پس‌کوانتومی (نسخه 5)](#post-quantum-container-v5)
- [🛡️ نکات امنیتی](#security-notes)
- [🚦 کدهای خروج](#exit-codes)
- [🏗️ ساخت](#build)
- [🗂️ فایل‌ها](#files)
- [⚖️ مجوز](#license)

---

<a id="what-is-benc"></a>
## ✨ benc چیست؟

`benc` **هر فایل یا پوشه‌ای** را به یک ظرف رمزگذاری‌شده تبدیل می‌کند — و
دوباره به حالت اول برمی‌گرداند — محافظت‌شده با یک رمز عبور. Payloads *قبل*
از رمزگذاری فشرده می‌شوند (به‌طور پیش‌فرض LZMA2، یا Zstd) و *بعد* از رمزگشایی
از حالت فشرده خارج می‌شوند.

خروجی پیش‌فرض یک **ظرف باینری فشرده** است. با `--textout` به جای آن یک ظرف
**ASCII 7-bit** دریافت می‌کنید که به‌طور امن از طریق ایمیل، چت، USB، ویرایشگرهای
خطی، کنترل نسخه و پرینترها منتقل می‌شود. یک فایل باینری با magic آن شناسایی
و به‌طور شفاف رمزگشایی می‌شود.

<div align="center">

| 🎯 یک رمز عبور | 🧊 بدون وابستگی | 🌍 همه‌جا | 🧾 امن برای متن |
|:---:|:---:|:---:|:---:|
| رمزگذاری و رمزگشایی فایل‌ها **و** پوشه‌ها | crypto + codecs داخل پروژه | Windows → macOS → Linux → BSD → Termux | ظرف‌های ASCII/base64 در صورت درخواست |

</div>

> 🧬 **خودکفا به طراحی.** SHA-256، HMAC، PBKDF2، ChaCha20، base64، parser ظرف **و**
> هر دو codec LZMA2 و Zstd در این درخت منبع زندگی می‌کنند. بدون OpenSSL، بدون
> libsodium، بدون باینری‌های `xz`/`zstd` — فقط یک کامپایلر C99. همین است که
> اجازه می‌دهد همان کد روی یک جعبه کم‌توان و یک Mac مدرن اجرا شود.

---

<a id="quick-start"></a>
## ⚡ شروع سریع

```console
$ benc notes.pdf
Password:
Repeat password:
Encrypted notes.pdf -> notes.pdf.bcb  (16 B, 0.2 s)

$ benc notes.pdf.bcb
Password:
Decrypted notes.pdf.bcb -> notes.pdf  (16 B, 0.2 s)

$ benc --textout notes.pdf
Password:
Repeat password:
Encrypted notes.pdf -> notes.pdf.bct  (16 B, 0.2 s)

$ benc --textout notes.pdf.bct
Password:
Decrypted notes.pdf.bct -> notes.pdf  (16 B, 0.2 s)

$ benc photos/                    # یک پوشه ابتدا در tar بسته‌بندی می‌شود
Password:
Repeat password:
Encrypted photos/ -> photos.bcb  (159 B, 0.2 s)

$ benc photos.bcb                  # ... و بعداً دوباره باز می‌شود
Password:
Extracted photos.bcb -> photos  (159 B, 0.2 s)
```

**هر کاری که benc می‌تواند انجام دهد:**

```console
benc -c zstd -l 19 -T 8 notes.pdf         # فشرده‌سازی با zstd سطح 19 روی 8 ترد
benc --no-compress -p secret notes.pdf   # ذخیره بدون فشرده‌سازی
benc -i 1000 backup.tar                   # تعداد تکرار PBKDF2 برای ظرف‌های جدید
benc -b notes.pdf                         # اجبار به ظرف باینری
benc -t notes.pdf                         # اجبار به ظرف متنی ASCII
benc -n notes.pdf.bcb                    # بازیابی نام فایل ذخیره‌شده هنگام رمزگشایی
```

**پس‌کوانتومی (فرمت ظرف نسخه 5، نسخه ابزار 1.9.3):**

```console
$ benc --keygen --output kem                     # تولید جفت کلید Kyber-768 (kem.pub / kem.priv)
$ benc --kem kem.pub notes.pdf                 # رمزگذاری برای گیرنده پس‌کوانتومی
$ benc --key kem.priv notes.pdf.bcb          # رمزگشایی با کلید خصوصی گیرنده

$ benc --hybrid --kem kem.pub notes.pdf      # ترکیبی: مستر رمز عبور + secret مشترک KEM
$ benc --key kem.priv notes.pdf.bcb --hybrid # ترکیبی: رمزگشایی با رمز عبور + کلید خصوصی
```

> ℹ️ اندازه‌ها و زمان‌ها با ورودی و ماشین متفاوت‌اند. خروجی پیش‌فرض ظرف
> باینری `.bcb` است؛ `--textout` ظرف ASCII `.bct` را انتخاب می‌کند.
> خط تعامل تنها خروجی ترمینال است: خط وضعیت واحد در حین اجرا پاک و دوباره
> ترسیم می‌شود، و نتیجهٔ نهایی یک‌بار پس از پایان کار چاپ می‌شود.

---

<a id="usage"></a>
## 🧭 استفاده

```console
benc [options] <input> [output]        رمزگذاری یا رمزگشایی (خودکار)
benc encrypt [options] <input> [output]         # نام‌های مستعار: enc, e
benc decrypt [options] <input> [output]         # نام‌های مستعار: dec, d
benc info <file>
benc selftest
benc --help
benc --version
```

**نام‌های خروجی پیش‌فرض**

- 🔒 `encrypt` → `<input>.bcb` (ظرف باینری، **پیش‌فرض**)، یا `<input>.bct`
  با `--textout` (ظرف متنی)
- 🔓 `decrypt` → ورودی با حذف `.bct` / `.bcb` (یا `.benc` قدیمی)، یا
  `<input>.dec` اگر هیچ‌کدام مطابقت نداشت
- 📁 یک پوشه همان نام‌گذاری را حفظ می‌کند؛ encrypt آن را به‌صورت `dir/` گزارش
  می‌دهد و decrypt به‌صورت `Extracted …`

اگر دستوری داده نشود، `benc` ظرف را از روی هدر آن شناسایی کرده و به‌طور
خودکار رمزگذاری یا رمزگشایی می‌کند.

### ⚙️ گزینه‌ها

| گزینه | معنی |
| :--- | :--- |
| `-o, --output FILE` | نتیجه را در `FILE` بنویس |
| `-p, --password PASS` | رمز عبور را از خط فرمان بگیر |
| `-P, --password-file F` | رمز عبور را از خط اول `F` بخوان |
| `-i, --iterations N` | تعداد تکرار PBKDF2 برای فایل‌های جدید (پیش‌فرض `210000`) |
| `-c, --compress NAME` | `lzma2` (پیش‌فرض)، `zstd`، `none` |
| `--no-compress` | معادل `--compress none` |
| `-b, --binout` | ظرف باینری فشرده (پیش‌فرض) |
| `-t, --textout` | ظرف متنی ASCII/base64 به جای آن |
| `-l, --level N` | سطح فشرده‌سازی (پیش‌فرض codec وقتی حذف شود) |
| `-T, --threads N` | تردهای worker برای compressor (`0` = همهٔ هسته‌ها) |
| `-f, --force` | بازنویسی یک فایل خروجی موجود |
| `-n, --use-header-name` | هنگام رمزگشایی، نام فایل ذخیره‌شده را بازیابی کن |
| `--no-name` | هنگام رمزگذاری، نام اصلی فایل را ذخیره نکن |
| `-q, --quiet` | بدون پیشرفت و بدون پیام نتیجه |
| `-h, --help` | نمایش متن راهنما |
| `-v, --version` | نمایش نسخه |
| `-k, --kem FILE` | فایل کلید عمومی پس‌کوانتومی (رمزگذاری، Kyber-768) |
| `--key FILE` | فایل کلید خصوصی پس‌کوانتومی (رمزگشایی) |
| `--hybrid` | مشتق کلید فایل از طریق HKDF از مستر رمز عبور + secret مشترک KEM |
| `--keygen` | تولید جفت کلید Kyber-768 (پایهٔ خروجی از `--output`، پیش‌فرض `kem`) |

---

<a id="passwords-stdin"></a>
## 🔑 رمزهای عبور و stdin

اگر **stdin یک ترمینال** باشد، رمز عبور بدون echo خوانده می‌شود و هنگام
رمزگذاری دوبار پرسیده می‌شود. اگر **stdin یک pipe** باشد (اسکریپت‌ها، CI)،
یک خط خوانده می‌شود:

```console
printf 'secret\nsecret\n' | benc encrypt -f backup.tar
```

> ⚠️ `-p` برای اسکریپت‌ها راحت است اما رمز عبور را در لیست فرآیندها نمایان
> می‌کند. ترجیحاً از prompt، pipe یا `--password-file` استفاده کنید.

> ℹ️ `-i` فقط روی ظرف‌های **جدیداً ایجادشده** اثر دارد. رمزگشایی همیشه از
> تعداد تکرار ذخیره‌شده داخل فایل استفاده می‌کند.

---

<a id="compression-directories"></a>
## 🗜️ فشرده‌سازی و پوشه‌ها

یک پوشه داده‌شده به‌عنوان ورودی ابتدا با `tar` بسته‌بندی می‌شود (خود پوشه
ذخیره می‌شود تا هنگام رمزگشایی دوباره ایجاد شود)، سپس فشرده، سپس رمزگذاری
می‌شود. هنگام رمزگشایی payload رمزگشایی، از حالت فشرده خارج و در یک پوشهٔ
جدید باز می‌شود.

payload با **LZMA2** به‌طور پیش‌فرض فشرده می‌شود؛ `-c/--compress zstd`
Zstd را انتخاب می‌کند و `--no-compress` (یا `-c none`) فشرده‌سازی را خاموش
می‌کند. با `-l/--level` و `-T/--threads` تنظیم کنید:

```console
benc -c zstd -l 19 -T 8 project/       # zstd سطح 19 روی 8 ترد
benc --no-compress -p secret notes.txt
benc -c lzma notes.txt                 # نام مستعار برای lzma2 پیش‌فرض
```

| Codec | سطوح | تردها | بک‌اند |
| :--- | :--- | :--- | :--- |
| 🧱 `lzma2` (پیش‌فرض) | `0-9` (`6`) | `-T` (پذیرفته می‌شود) | داخلی (`benc_codecs.c`) |
| ⚡ `zstd` | `1-19` (`3`) | `-T` (پذیرفته می‌شود) | داخلی (`benc_codecs.c`) |
| 🚫 `none` | — | نه | داخلی (بدون فشرده‌سازی) |

هر دو codec داخل `benc_codecs.c` اجرا می‌شوند؛ هیچ کتابخانه یا ابزار خط فرمانی
درگیر نیست. جریان LZMA2 با ابزار `xz` بایت-سازگار است و خروجی Zstd یک فریم
Zstd استاندارد قابل خواندن توسط ابزار `zstd` است.

با `-T 0` (پیش‌فرض) codec‌های thread-aware از همهٔ هسته‌ها استفاده می‌کنند.
codec، سطح و تعداد تردهای انتخاب‌شده در هدر authenticated ذخیره می‌شوند، بنابراین
`benc info` آن‌ها را **بدون رمز عبور** نمایش می‌دهد.

---

<a id="container-format"></a>
## 📜 فرمت ظرف

```text
-----BEGIN BENC FILE-----
Version: 5
KDF: PBKDF2-HMAC-SHA256
Iterations: 210000
Cipher: ChaCha20
MAC: HMAC-SHA256
Compression: lzma2
Compression-Level: 6
Compression-Threads: 0
Input: file
Mode: password
KEM: none
KEM-Public-Key: <base64 or empty>
KEM-Ciphertext: <base64 or empty>
Salt: <base64>
Nonce: <base64>
Name: <base64>
Size: <bytes or ->
-----BEGIN BENC DATA-----
<base64 body>
-----END BENC DATA-----
-----END BENC FILE-----
```

- 🧂 `Salt` برابر 16 بایت تصادفی، `Nonce` برابر 8 بایت تصادفی — هر دو برای
  هر فایل تازه.
- 🏷️ `Name` نام پایهٔ base64-encoded منبع (فایل یا پوشه) است؛ `Size` تعداد
  بایت‌های تحویل‌داده‌شده به cipher پس از فشرده‌سازی است (`-` وقتی پلتفرم
  نمی‌تواند آن را تعیین کند).
- 🗜️ `Compression` نام codec، `Compression-Level` سطح آن،
  `Compression-Threads` تعداد worker درخواستی (`0` = همهٔ هسته‌ها).
  `Input` برای پوشهٔ بسته‌بندی‌شده `tar` است، در غیر این صورت `file`.
- 🕰️ ظرف‌های **نسخه 1** (بدون فیلدهای فشرده‌سازی) هنوز خوانده و رمزگشایی می‌شوند.
- 🧾 ظرف‌های **نسخه 4** (فرمت قبلی) هنوز خوانده و رمزگشایی می‌شوند.
- 🚫 **نسخه‌های 2 و 3** توسط این ابزار تولید نمی‌شوند: آن‌ها به یک خانوادهٔ
  ظرف دیگر تعلق دارند (PBKDF2-HMAC-SHA256+SHAKE256، ChaCha20-Cascade-512،
  KMAC256) و توسط `parse_header` با خطای *unsupported key derivation function*
  رد می‌شوند.
- 📦 **نسخه 5** فرمت ظرف فعلی است که توسط نسخهٔ ابزار **1.9.3** نوشته می‌شود:
  فیلدهای پس‌کوانتومی `Mode`، `KEM`، `KEM-Public-Key` و `KEM-Ciphertext` را
  به ترتیب فیلدهای نسخه 4 اضافه می‌کند. ظرف‌های قدیمی‌تر نسخه 1 و 4 هنوز
  قابل خواندن‌اند.
- 📦 body بار (payload) رمزگذاری‌شده است، به دنبال آن یک tag 32-بایتی، base64
  encoded در خطوط 64-کاراکتری.

### 🧊 ظرف باینری (`-b` / `--binout`، پیش‌فرض)

خروجی پیش‌فرض ظرف باینری فشرده است: خط هدر canonical، سپس payload رمزگذاری‌شده،
سپس tag 32-بایتی — همهٔ بایت‌های خام. با `--textout` خروجی به‌جای آن ظرف
متنی ASCII/base64 است (ASCII 7-bit، body base64). شکل باینری با magic هدر
canonical (`benc|<version>|...`) شروع می‌شود و به‌طور شفاف شناسایی و رمزگشایی
می‌شود.

**برنامهٔ کلید**

```text
key = PBKDF2-HMAC-SHA256(password, salt, iterations, 64)   # enc key = 32 اول، mac key = 32 دوم
tag = HMAC-SHA256(mac_key, canonical_header || ciphertext)
```

برای ظرف‌های پس‌کوانتومی (`Mode: pq` یا `Mode: hybrid`) کلید فایل از طریق
HKDF-SHA256 روی مستر secret PBKDF2 و secret مشترک KEM مشتق می‌شود:

```text
prk = HKDF-Extract(salt = <pbkdf2 master secret>, ikm = <kem shared secret>)
key = HKDF-Expand(prk, info = "benc v1.3 hybrid key v1", length = 64)
     # -> enc_key[32] || mac_key[32]
```

فیلدهای فشرده‌سازی در هدر canonical قرار دارند، بنابراین تغییر codec، سطح یا
نوع ورودی ثبت‌شده tag را دقیقاً مانند تغییر salt باطل می‌کند.

---

<a id="post-quantum-container-v5"></a>
## 🌌 ظرف پس‌کوانتومی (نسخه 5)

نسخه **5** — نوشته‌شده توسط نسخهٔ ابزار **1.9.3** — هدر نسخه 4 را با سه فیلد
پس‌کوانتومی گسترش می‌دهد:

```text
Mode: password        # مبتنی بر رمز عبور (پیش‌فرض)، فقط-pq، ترکیبی
KEM: none             # بدون KEM، یا ml-kem-768
KEM-Public-Key: <base64>    # کلید عمومی KEM، base64 encoded
KEM-Ciphertext: <base64>   # ciphertext کپسوله‌شدهٔ KEM، base64 encoded
```

- 🔐 `Mode: password` پیش‌فرض است و برنامهٔ کلید نسخه 4 را حفظ می‌کند
  (PBKDF2-HMAC-SHA256 master تقسیم‌شده به کلید cipher و کلید MAC).
- 🔒 `Mode: pq` کپسوله‌سازی کلید پس‌کوانتومی را برای کلید payload انتخاب می‌کند.
- 🔗 `Mode: hybrid` مستر secret رمز عبور و secret مشترک KEM را با
  HKDF-SHA256 ترکیب می‌کند تا کلید فایل مشتق شود (بالا را ببینید).

کلید عمومی KEM و ciphertext در هدر base64 هستند و مانند هر فیلد هدر
authenticated دیگر تحت HMAC tag قرار می‌گیرند. گزینه‌های خط فرمان متناظر
`--kem`، `--key`، `--hybrid` و `--keygen` هستند.

> ℹ️ Kyber-768 پیاده‌سازی مرجع رسمی pq-crystals است، vendored شده در
> `vendor/kyber/` (public domain / Apache-2.0) و توسط `benc_kem.c` wrap شده —
> هیچ کتابخانهٔ خارجی لازم نیست و گزینه‌های پس‌کوانتومی همیشه در دسترس‌اند.
> این encoding round-3 Kyber است که ML-KEM-768 بر پایهٔ آن ساخته شده، نه KDF
> نهایی FIPS 203، بنابراین کلیدها با پیاده‌سازی‌های دیگر ML-KEM قابل تبادل
> نیستند. مسیر مبتنی بر رمز عبور همچنان مسیر توصیه‌شده و کاملاً تأییدشده است.

---

<a id="security-notes"></a>
## 🛡️ نکات امنیتی

| ویژگی | جزئیات |
| :--- | :--- |
| 🔐 **محرمانگی** | ChaCha20 با کلید 256-bit و یک nonce تازه برای هر فایل. |
| 🧾 **یکپارچگی** | Encrypt-then-MAC. Tag کل هدر (salt، nonce، پارامترهای KDF، نام، اندازه) و هر بایت ciphertext را پوشش می‌دهد. تغییر هر کاراکتر رمزگشایی را ناموفق می‌کند. |
| 🫥 **بدون plaintext جزئی** | کل ظرف *قبل* از ایجاد فایل خروجی authenticated می‌شود. یک رمز عبور اشتباه یا یک فایل تغییریافته هیچ plaintextی پشت سر نمی‌گذارد. payload‌های فشرده‌شده در فایل‌های موقت private (`0600`) decrypt و decompress می‌شوند که بعداً و توسط handler وقفه حذف می‌شوند. |
| 🗝️ **مدیریت رمز عبور** | رمزهای عبور هرگز ذخیره نمی‌شوند. کلیدها پس از استفاده از حافظه پاک می‌شوند. |
| 👁️ **Metadata** | نام و اندازهٔ فایل اصلی در هدر هستند و تحت tag پوشش دارند، اما **secret نیستند**: `benc info` آن‌ها را بدون رمز عبور نشان می‌دهد. اندازه همیشه قابل مشاهده است چون طول payload را تعیین می‌کند. |
| 🎲 **تصادفی‌سازی** | `/dev/urandom` روی POSIX، `BCryptGenRandom` روی Windows.  |
| 🧹 **فایل‌های موقت** | آرشیو tar، payload فشرده‌شده و خروجی staged روی RAM disk سیستم‌عامل (`/dev/shm` روی Linux، temp dir روی Windows) زندگی می‌کنند، بنابراین plaintext هرگز روی دیسک قابل بازیابی نمی‌نشیند. نتیجه فقط پس از نوشته شدن کامل به جای خود منتقل می‌شود. |
| 🕵️ **خطاهای غیرقابل تمایز** | یک رمز عبور اشتباه و یک فایل تغییریافته عمداً همان خطا را تولید می‌کنند. |

> 🧪 این یک پیاده‌سازی جمع‌وجور و قابل audit است — **نه** جایگزینی برای
> `age` یا `gpg` در محیط‌های high-assurance.

---

<a id="exit-codes"></a>
## 🚦 کدهای خروج

`benc` برای هر کلاس شکست یک کد خروج خاص و پایدار برمی‌گرداند تا اسکریپت‌ها
بدون parse کردن پیام‌ها واکنش نشان دهند.

| کد | معنی |
| :---: | :--- |
| `0` | ✅ موفقیت |
| `1` | ⚠️ خطای نامشخص (مثلاً شکست داخلی یا مسیر random ضعیف) |
| `2` | 🔑 شکست authentication: رمز عبور اشتباه یا ظرف تغییریافته |
| `3` | 🧭 خطای استفاده: گزینهٔ bad/ناشناخته، آرگومان گمشده یا اضافی |
| `4` | 📥 خطای ورودی: ورودی قابل باز کردن یا خواندن نیست، یا ورودی == خروجی |
| `5` | 📤 خطای خروجی: نمی‌توان خروجی ایجاد/نوشت، یا بدون `-f` وجود دارد |
| `6` | 📜 خطای فرمت: فایل benc نیست، هدر malformed، base64 bad، truncated |
| `7` | 🚫 ظرف پشتیبانی‌نشده: نسخه، KDF، cipher، authenticator یا codec |
| `8` | 💥 کمبود حافظه |
| `9` | 🗝️ مشکل رمز عبور: گمشده، خالی، خیلی طولانی یا تلاش‌های بیش از حد |
| `10` | 🗜️ شکست فشرده/از حالت فشرده خارج، یا pack/unpack پوشه |
| `11` | 🧪 built-in self-test (`benc selftest`) شکست گزارش داد |

یک اجرا که توسط signal وقفه داده شود وضعیت shell مرسوم `128 + signal`
را حفظ می‌کند (برای مثال `130` برای `SIGINT`)، پس از پاک‌سازی هر
خروجی نیمه‌نوشته.

---

<a id="using-libbenc"></a>
## 🧩 استفاده از `libbenc` در کد C++ شما

`benc` روی **libbenc** ساخته شده است، یک کتابخانه C99 مستقل و بدون
وابستگی. شما می‌توانید آن را در برنامه‌های C یا C++ خود لینک کنید.

### 1. دریافت کتابخانه

```console
make library              # ساخت dist/libbenc/  (static + shared)
make library TYPE=static  # فقط static
make library TYPE=shared  # فقط shared
```

توزیع فقط شامل موارد زیر است:

```text
dist/libbenc/
├── include/benc/
│   ├── benc.h
│   ├── benc_export.h
│   └── benc_version.h
└── lib/
    ├── libbenc.a
    └── libbenc.so  (یا .dylib / .dll)
```

### 2. include و link

```cpp
#include <benc/benc.h>
#include <cstdio>
#include <cstring>

int main() {
    const char *msg = "hello, libbenc";
    const char *pw  = "correct horse battery staple";

    benc_encrypt_opts eo;
    benc_encrypt_opts_init(&eo);
    eo.password = reinterpret_cast<const uint8_t *>(pw);
    eo.password_len = std::strlen(pw);
    eo.compression = BENC_COMP_ZSTD;

    benc_buf ct = BENC_BUF_INIT, pt = BENC_BUF_INIT;
    benc_status s = benc_encrypt(
        reinterpret_cast<const uint8_t *>(msg), std::strlen(msg), &eo, &ct);
    if (s != BENC_OK) {
        std::fprintf(stderr, "encrypt: %s\\n", benc_strerror(s));
        return 1;
    }

    benc_decrypt_opts dopt;
    benc_decrypt_opts_init(&dopt);
    dopt.password = reinterpret_cast<const uint8_t *>(pw);
    dopt.password_len = std::strlen(pw);
    s = benc_decrypt(ct.data, ct.len, &dopt, &pt, nullptr);
    if (s != BENC_OK) {
        benc_buf_free(&ct);
        std::fprintf(stderr, "decrypt: %s\\n", benc_strerror(s));
        return 2;
    }

    std::printf("%.*s\\n", (int)pt.len, reinterpret_cast<const char *>(pt.data));
    benc_buf_free(&ct);
    benc_buf_free_secure(&pt);
    return 0;
}
```

### 3. کامپایل

```console
# static link (اجراپذیر خودکفا)
g++ -std=c++17 -O2 -I dist/libbenc/include example.cpp dist/libbenc/lib/libbenc.a -o example

# dynamic link
g++ -std=c++17 -O2 -I dist/libbenc/include example.cpp -L dist/libbenc/lib -lbenc -o example
export LD_LIBRARY_PATH=dist/libbenc/lib:$LD_LIBRARY_PATH
./example
```

### 4. CMake

```cmake
find_package(libbenc REQUIRED)
target_link_libraries(myapp PRIVATE libbenc::libbenc)
```

### نکات برای کاربران C++

- `benc_buf` یک struct C ساده است؛ آن را با `benc_buf_free()` /
  `benc_buf_free_secure()` آزاد کنید (دومی plaintext secret را zeroise می‌کند).
- همهٔ توابع `benc_status` برمی‌گردانند (منفی در شکست)؛ از
  `benc_strerror()` برای پیام قابل خواندن انسان استفاده کنید.
- کتابخانه **thread-safe** است: عملیات مستقل می‌توانند به‌طور همزمان بدون
  state مشترک mutable و بدون lock اجرا شوند.
- بدون state سراسری، بدون پیکربندی پنهان — `benc_env`/`benc_limits` را
  صریحاً پاس دهید (یا `NULL` برای پیش‌فرض‌ها).
- کتابخانه هرگز throw نمی‌کند؛ فقط کدهای status برمی‌گرداند.

---

---

<a id="libbenc-api"></a>
## 📚 مرجع API libbenc

همهٔ توابع در `<benc/benc.h>` اعلان شده‌اند (و `<benc/benc_fs.h>` برای
helperهای filesystem). همه‌چیز C99، `extern "C"`-safe و thread-safe است.

### کدهای status

| ثابت | مقدار | معنی |
| :--- | :---: | :--- |
| `BENC_OK` | 0 | موفقیت |
| `BENC_E_INTERNAL` | -1 | خطای داخلی |
| `BENC_E_AUTH` | -2 | رمز عبور/کلید اشتباه یا ظرف تغییریافته |
| `BENC_E_INVALID_ARG` | -3 | آرگومان / گزینه / struct بد |
| `BENC_E_INPUT` | -4 | ورودی قابل خواندن نیست |
| `BENC_E_OUTPUT` | -5 | خروجی قابل نوشتن نیست / بدون `-f` وجود دارد |
| `BENC_E_FORMAT` | -6 | ظرف benc نیست / malformed / truncated |
| `BENC_E_UNSUPPORTED` | -7 | نسخه / KDF / cipher / codec پشتیبانی‌نشده |
| `BENC_E_NOMEM` | -8 | کمبود حافظه |
| `BENC_E_PASSWORD` | -9 | رمز عبور گمشده / خالی / خیلی طولانی |
| `BENC_E_CODEC` | -10 | شکست (de)compression یا tar |
| `BENC_E_SELFTEST` | -11 | self-test داخلی شکست |
| `BENC_E_CANCELLED` | -12 | لغو شده توسط callback |
| `BENC_E_LIMIT` | -13 | محدودیت اندازه / entry تجاوز شده |
| `BENC_E_RANDOM` | -14 | منبع entropy در دسترس نیست |
| `BENC_E_BUFFER_TOO_SMALL` | -15 | بافر caller خیلی کوچک |

### ثابت‌ها

| ثابت | مقدار | توضیح |
| :--- | :--- | :--- |
| `BENC_KEM_PUBLIC_KEY_LEN` | 1184 | اندازهٔ کلید عمومی Kyber-768 |
| `BENC_KEM_SECRET_KEY_LEN` | 2400 | اندازهٔ کلید خصوصی Kyber-768 |
| `BENC_KEM_CIPHERTEXT_LEN` | 1088 | اندازهٔ ciphertext Kyber-768 |
| `BENC_KEM_SHARED_SECRET_LEN` | 32 | اندازهٔ secret مشترک |
| `BENC_UNLIMITED` | `UINT64_MAX` | بدون محدودیت |

### Enumها

```c
benc_comp:    BENC_COMP_NONE (0), BENC_COMP_LZMA2 (1), BENC_COMP_ZSTD (2)
benc_format:  BENC_FMT_BINARY (0, .bcb), BENC_FMT_TEXT (1, .bct)
benc_mode:    BENC_MODE_PASSWORD (0), BENC_MODE_PQ (1), BENC_MODE_HYBRID (2)
```

### انواع هسته

```c
typedef struct benc_buf {
    uint8_t *data; size_t len, cap;
    void (*free_fn)(void*, void*, size_t); void *free_ctx;
} benc_buf;
#define BENC_BUF_INIT {0,0,0,0,0}

typedef struct benc_env {          /* allocator + randomness (همه اختیاری) */
    uint32_t struct_size, flags;
    void *(*alloc)(void*, size_t);
    void *(*realloc)(void*, void*, size_t, size_t);
    void (*free)(void*, void*, size_t);
    void *alloc_ctx;
    int  (*random)(void*, uint8_t*, size_t);  /* 0 = ok */
    void *random_ctx;
} benc_env;

typedef struct benc_limits {       /* 0 = پیش‌فرض امن، BENC_UNLIMITED = بدون محدودیت */
    uint32_t struct_size, flags;
    uint64_t max_input_bytes;     /* پیش‌فرض 1 GiB */
    uint64_t max_output_bytes;    /* پیش‌فرض 1 GiB (محافظ decompression-bomb) */
    uint32_t max_iterations;      /* پیش‌فرض 10,000,000 */
    uint32_t max_tar_entries;     /* پیش‌فرض 1,000,000 */
    uint32_t max_path_len;        /* پیش‌فرض 4096 */
} benc_limits;

typedef int (*benc_progress_fn)(uint64_t done, uint64_t total, void *user);
/* برگشت غیرصفر عملیات را لغو می‌کند (BENC_E_CANCELLED) */
```

### API RAM یک‌مرحله‌ای

```c
benc_status benc_encrypt(const uint8_t *in, size_t in_len,
                        const benc_encrypt_opts *opts, benc_buf *out);
benc_status benc_decrypt(const uint8_t *in, size_t in_len,
                        const benc_decrypt_opts *opts, benc_buf *out, void *info);
size_t      benc_encrypt_bound(size_t in_len, const benc_encrypt_opts *opts);
benc_status benc_encrypt_into(const uint8_t *in, size_t in_len,
    const benc_encrypt_opts *opts, uint8_t *out, size_t out_cap, size_t *out_len);
benc_status benc_decrypt_into(const uint8_t *in, size_t in_len,
    const benc_decrypt_opts *opts, uint8_t *out, size_t out_cap,
    size_t *out_len, void *info);
```

### گزینه‌ها

```c
typedef struct benc_encrypt_opts {
    uint32_t struct_size, flags;
    const benc_env    *env;
    const benc_limits *limits;
    const uint8_t *password;  size_t password_len;
    uint32_t iterations;               /* 0 = 210000 */
    benc_comp compression;  int32_t level;  int32_t threads;
    benc_format format;  benc_mode mode;
    const uint8_t *kem_public_key;  size_t kem_public_key_len;
    const char *name;  size_t name_len;
    benc_progress_fn progress;  void *progress_user;
} benc_encrypt_opts;

typedef struct benc_decrypt_opts {
    uint32_t struct_size, flags;
    const benc_env    *env;
    const benc_limits *limits;
    const uint8_t *password;  size_t password_len;
    const uint8_t *kem_secret_key;  size_t kem_secret_key_len;
    benc_progress_fn progress;  void *progress_user;
} benc_decrypt_opts;
```

### راحتی رشته

```c
benc_status benc_encrypt_string(const char *plaintext, const char *password,
    const benc_encrypt_opts *opts, benc_buf *out);   /* همیشه ظرف متنی */
benc_status benc_decrypt_string(const char *container, const char *password,
    benc_buf *out);
```

### فقط فشرده‌سازی

```c
benc_status benc_compress(const void *env, int comp, int level, int threads,
    const uint8_t *in, size_t in_len, benc_buf *out, void *limits,
    benc_progress_fn progress, void *user);
benc_status benc_decompress(const void *env, int comp,
    const uint8_t *in, size_t in_len, benc_buf *out, void *limits,
    benc_progress_fn progress, void *user);
```

### بررسی

```c
benc_status benc_container_info(const uint8_t *in, size_t in_len, void *info);
benc_status benc_container_verify(const uint8_t *in, size_t in_len,
    const benc_decrypt_opts *opts);   /* فقط authenticate، بدون نوشتن */
```

### Tar در RAM

```c
benc_status benc_tar_read(const void *env, const uint8_t *tar, size_t len,
    int (*visit)(const void*, void*), void *user, void *limits);
```

### کلیدها

```c
benc_status benc_kem_keygen(const void *env,
    uint8_t pk[BENC_KEM_PUBLIC_KEY_LEN], uint8_t sk[BENC_KEM_SECRET_KEY_LEN]);
benc_status benc_kem_encapsulate(const void *env, uint8_t *ct, size_t *ctlen,
    uint8_t *ss, size_t *sslen, const uint8_t *pk, size_t pklen);
benc_status benc_kem_decapsulate(const void *env, uint8_t *ss, size_t *sslen,
    const uint8_t *ct, size_t ctlen, const uint8_t *sk, size_t sklen);
benc_status benc_kem_fingerprint(const uint8_t pk[BENC_KEM_PUBLIC_KEY_LEN],
    char out_hex[17]);
```

### ابزارها

```c
benc_status benc_selftest(char *report, size_t cap, size_t *report_len);
void        benc_zeroize(void *p, size_t n);
const char *benc_version(void);
uint32_t    benc_abi_version(void);
const char *benc_strerror(benc_status s);
int         benc_status_to_exit_code(benc_status s, int cancelled_by_signal);
const char *benc_license(void);
void        benc_buf_free(benc_buf *b);
void        benc_buf_free_secure(benc_buf *b);
void        benc_env_init(benc_env *e);
void        benc_limits_init(benc_limits *l);
void        benc_encrypt_opts_init(benc_encrypt_opts *o);
void        benc_decrypt_opts_init(benc_decrypt_opts *o);
```

### ماژول Filesystem (`benc_fs.h`, `WITH_FS=1`)

```c
benc_status benc_encrypt_file(const char *in, const char *out,
    const benc_encrypt_opts *opts, const void *fs_opts);
benc_status benc_decrypt_file(const char *in, const char *out,
    const benc_decrypt_opts *opts, const void *fs_opts);
benc_status benc_encrypt_dir(const char *dir, const char *out,
    const benc_encrypt_opts *opts, const void *fs_opts);
benc_status benc_decrypt_dir(const char *in, const char *dest,
    const benc_decrypt_opts *opts, const void *fs_opts);
```

### متغیرهای محیطی

| متغیر | معنی |
| :--- | :--- |
| `BENC_PASSWORD_FILE` | خواندن رمز عبور از این فایل |
| `BENC_TMPDIR` | پوشهٔ staging برای فایل‌های موقت |
| `BENC_THREADS` | تردهای worker برای فشرده‌سازی |
| `NO_COLOR` | غیرفعال کردن خروجی رنگی/پیشرفت |

---

---

<a id="build"></a>
## 🏗️ ساخت

Makefile می‌داند چگونه برای هر پلتفرم پشتیبانی‌شده بسازد و پیام روشنی
وقتی toolchain گمشده باشد چاپ می‌کند.

```console
make                  # ساخت native، تولید ./benc (نام مستعار `make native`)
make native           # ساخت native، تولید ./benc
make native-optimized # ساخت native با -march=native (tuning CPU میزبان) -> ./benc
make linux            # -> build/linux/benc
make linux-386        # -> build/linux-386/benc
make linux-amd64      # -> build/linux-amd64/benc
make linux-arm        # -> build/linux-arm/benc
make linux-arm64      # -> build/linux-arm64/benc
make macos            # -> build/macos/benc
make macos-amd64      # -> build/macos-amd64/benc
make macos-arm64      # -> build/macos-arm64/benc
make macos-universal  # macOS universal، arm64 + amd64 -> build/macos-universal/benc
make termux           # -> build/termux/benc
make termux-arm64     # -> build/termux-arm64/benc
make bsd              # -> build/bsd/benc
make bsd-386          # -> build/bsd-386/benc
make bsd-amd64        # -> build/bsd-amd64/benc
make bsd-arm          # -> build/bsd-arm/benc
make bsd-arm64        # -> build/bsd-arm64/benc
make windows          # -> build/windows-amd64/benc.exe + build/windows-386/benc.exe
make windows-amd64    # -> build/windows-amd64/benc.exe
make windows-386      # -> build/windows-386/benc.exe
make windows-arm      # -> build/windows-arm/benc.exe
make windows-arm64    # -> build/windows-arm64/benc.exe
make windows-msvc     # ساخت با MSVC (cl) از یک VS developer prompt
make nace-drex        # optional Nace Drex client -> build/nace/nace-drex
make all-platforms    # ساخت هر پلتفرمی که toolchain آن نصب باشد
make check            # نمایش toolchainهای شناسایی‌شده
make test             # اجرای test suite با native build
make install          # نصب در $(PREFIX)/bin (پیش‌فرض /usr/local)
make clean            # حذف همهٔ محصولات build
make distclean        # همان clean
make help             # نمایش این لیست target
```

> ⚡ `make native-optimized` مقدار `-march=native` را اضافه می‌کند، binary را برای
> CPU‌ای که روی آن ساخته شده tuning می‌کند. ممکن است روی پردازنده‌های قدیمی‌تر
> یا متفاوت اجرا نشود — برای یک binary قابل حمل از `make` ساده استفاده کنید.

> 🪟 Windows executableها icon برنامه (`img/benc.ico`) و یک version resource را
> از طریق `benc.rc`، کامپایل‌شده با `windres` (از `binutils-mingw-w64`)،
> embed می‌کنند و در هر build `windows-*` link می‌شوند.

> 🧩 `make nace-drex` helper اختیاری Nace Drex را از `nace_drex*.c` می‌سازد.
> آن sourceها بخشی از این repository نیستند، بنابراین target فقط وقتی کار می‌کند
> که شما آن‌ها را فراهم کنید.

### 🧰 Cross toolchains

Cross compilerها وقتی روی `PATH` باشند به‌طور خودکار picked up می‌شوند؛ هر کدام
را می‌توان روی command line override کرد.

| Target | متغیر toolchain | بستهٔ Debian/Ubuntu |
| :--- | :--- | :--- |
| `windows-amd64` | `WIN64_CC` (`x86_64-w64-mingw32-gcc`) | `gcc-mingw-w64-x86-64` |
| `windows-386` | `WIN32_CC` (`i686-w64-mingw32-gcc`) | `gcc-mingw-w64-i686` |
| `macos` | `MACOS_CC` (osxcross `o64-clang`) | osxcross |
| `termux` | `TERMUX_CC` (`aarch64-linux-android21-clang`) | Android NDK |
| `linux` از یک host غیر-Linux | `LINUX_CC` | هر Linux cross gcc |

```console
make windows WIN64_CC=/opt/mingw/bin/x86_64-w64-mingw32-gcc
make termux TERMUX_CC=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android21-clang
make linux STATIC=1          # binary کاملاً static، مفید برای distroهای قدیمی
make DEBUG=1                 # -O0 -g3
```

### 🧱 Direct build (بدون make)

| Platform | دستور |
| :--- | :--- |
| Linux, macOS, Termux, *BSD | `cc -std=c99 -O2 -o benc benc.c benc_codecs.c benc_tar.c` |
| Windows, MSVC | `cl /O2 /W3 benc.c benc_codecs.c benc_tar.c bcrypt.lib /Fe:benc.exe` |
| Windows, MinGW | `gcc -std=c99 -O2 -o benc.exe benc.c benc_codecs.c benc_tar.c -lbcrypt` |

فقط یک کامپایلر C99 لازم است؛ هر سه فایل منبع با هم کامپایل می‌شوند. مدل
tiny خیلی کوچک است. چون `size_t` آنجا 16-bit است، payloadهای Zstd به‌صورت
uncompressed ذخیره می‌شوند و فقط فایل‌های کوچک در حافظه جا می‌گیرند — ببینید

---

<a id="files"></a>
## 🗂️ فایل‌ها

```text
benc.c               CLI، فرمت ظرف و هستهٔ رمزگذاری
benc_platform.h      لایهٔ abstraction پلتفرم (OS، tty، file، path، entropy)
benc_kem.c           adapter Kyber-768 روی پیاده‌سازی مرجع vendored
benc_kem.h           رابط عمومی KEM
benc_codecs.c        codecهای native LZMA2 و Zstd
benc_codecs.h        رابط codec
benc_tar.c           tar داخلی برای payloadهای پوشه
benc_tar.h           رابط tar
benc.rc              Windows resource script (icon + version info)
img/benc.ico         icon برنامهٔ Windows
img/benc.png         icon پروژه استفاده‌شده در این README
Makefile             build cross-platform
tests/run_tests.sh   test suite end-to-end (make test)
tests/data/          fixtureهای سازگاری (خانوادهٔ نسخه 2 و 3)
```

## Please Donate!

We truly appreciate and thank you for any donation you can give to our project.

<img src="data:image/png;base64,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" alt="Ethereum donation QR code" width="195" />

Ethereum `0x6E6465394D14975956cd1BD37ab4E35F2C60300E`

Copyright&copy; 2026 [ArdeshirV](mailto:ArdeshirV@protonmail.com), Licensed under GPL<sup>v3+</sup>


---

> **توجه:** ترجمهٔ کامل فارسی در حال تکمیل است. برای اطلاعات کامل، نسخهٔ
> [English](README.md) را ببینید.

