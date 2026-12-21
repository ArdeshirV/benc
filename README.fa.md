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
  <img alt="license" src="https://img.shields.io/badge/license-Apache%202.0-718096?style=for-the-badge" />
</p>

<sub>ChaCha20 · HMAC-SHA256 · PBKDF2 · LZMA2 · Zstd — همگی داخل خود پروژه پیاده‌سازی شده‌اند</sub>

</div>

## 🔐 خلاصه فنی

> **benc** یک ابزار خط فرمان C99 بدون وابستگی است که هر فایل یا پوشه‌ای را با یک رمز عبور در یک ظرف (container) قابل حمل رمزگذاری می‌کند (به‌طور پیش‌فرض باینری `.bcb`، در صورت درخواست ASCII `.bct`)، با استفاده از **PBKDF2-HMAC-SHA256 → ChaCha20 → HMAC-SHA256** (رمزگذاری-سپس-MAC) با فشرده‌سازی LZMA2/Zstd، و از **ML-KEM (FIPS 203)** پس‌کوانتومی با مشتق کلید ترکیبی رمز عبور+KEM از طریق HKDF-SHA256 (فرمت ظرف نسخه 7) پشتیبانی می‌کند. روی **Windows, Linux, macOS و FreeBSD** بدون هیچ وابستگی زمان اجرا ساخته و اجرا می‌شود — پیاده‌سازی مرجع pq-crystals ML-KEM (FIPS 203) داخل پروژه vendored شده است.

> 📦 **libbenc یک کتابخانه کاملاً مستقل است.** هر کاری که benc انجام می‌دهد — رمزگذاری، رمزگشایی، فشرده‌سازی، فرمت ظرف، tar و KEM پس‌کوانتومی — در **libbenc**، یک کتابخانه C99 مستقل بدون وابستگی خارجی، قرار دارد. اجرایی `benc` فقط یک لایه CLI نازک روی آن است. شما می‌توانید libbenc را در برنامه‌های C یا C++ خود لینک کنید و از هر قابلیت روی بافرهای RAM و رشته‌ها استفاده کنید، بدون نیاز به CLI. ببینید [🧩 استفاده از libbenc در کد C++ خود](#using-libbenc) و [📚 مرجع API libbenc](#libbenc-api).

---

## 📖 فهرست مطالب

- [✨ benc چیست؟](#what-is-benc)
- [⚡ شروع سریع](#quick-start)
- [🧭 استفاده](#usage)
- [🔑 رمزهای عبور و stdin](#passwords-stdin)
- [🗜️ فشرده‌سازی و پوشه‌ها](#compression-directories)
- [📜 فرمت ظرف](#container-format)
- [🌌 ظرف پس‌کوانتومی (نسخه 7)](#post-quantum-container-v5)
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

**پس‌کوانتومی (فرمت ظرف نسخه 7، نسخه ابزار 1.9.3):**

```console
$ benc --keygen --output kem                     # تولید جفت کلید ML-KEM (FIPS 203) (kem.pub / kem.priv)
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
| `-k, --kem FILE` | فایل کلید عمومی پس‌کوانتومی (رمزگذاری، ML-KEM (FIPS 203)) |
| `--key FILE` | فایل کلید خصوصی پس‌کوانتومی (رمزگشایی) |
| `--hybrid` | مشتق کلید فایل از طریق HKDF از مستر رمز عبور + secret مشترک KEM |
| `--keygen` | تولید جفت کلید ML-KEM (FIPS 203) (پایهٔ خروجی از `--output`، پیش‌فرض `kem`) |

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
- 📦 **نسخه 7** فرمت ظرف فعلی است که توسط نسخهٔ ابزار **1.9.3** نوشته می‌شود:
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
## 🌌 ظرف پس‌کوانتومی (نسخه 7)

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

> ℹ️ **FIPS 203 ML-KEM** با پیاده‌سازی `mlkem-native` نسخهٔ v2.1.0
> (`vendor/mlkem-native/`، مجوز Apache-2.0 OR ISC OR MIT) و توسط `benc_mlkem.c`
> ارائه می‌شود. هر سه مجموعه‌پارامتر استاندارد پشتیبانی می‌شوند:
> **ML-KEM-512**، **ML-KEM-768**، **ML-KEM-1024**. هیچ کتابخانهٔ خارجی لازم نیست.
>
> ⚠️ ظرف‌های قدیمی Kyber round-3 (نسخهٔ ظرف v5/v6 و شناسهٔ `ml-kem-768`)
> **پشتیبانی نمی‌شوند** و به‌صراحت رد می‌شوند. BENC 2.0.0 از ML-KEM مطابق
> FIPS 203 با فرمت ظرف **v7** استفاده می‌کند.
>
> KEM یک امضای دیجیتال نیست و هویت فرستنده را تأیید نمی‌کند.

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

همهٔ توابع در هدرهای عمومی زیر `include/benc/` اعلان شده‌اند:
`benc.h` (هسته و API حافظه)، `benc_codecs.h` (فشرده‌سازی)،
`benc_kem.h` (ML-KEM-768)، `benc_tar.h`، `benc_crypto.h`، `benc_version.h`
و `benc_export.h`. همه‌چیز C99 و `extern "C"`-safe است.

API حافظه همان فرمت ظرف BENC نسخهٔ ۵/۶ را تولید و مصرف می‌کند که CLI
تولید می‌کند، بنابراین فایل‌ها میان کتابخانه و `benc` قابل تبادل‌اند.
حالت‌های KEM/PQ و hybrid در API حافظه پیاده‌سازی نشده و
`BENC_E_UNSUPPORTED` برمی‌گردانند؛ برای آن‌ها از CLI (`--kem` / `--key`)
استفاده کنید. تخصیص‌دهندهٔ سفارشی (`benc_env->alloc/free`) نیز فعلاً
پشتیبانی نمی‌شود و `BENC_E_UNSUPPORTED` می‌دهد.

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
| `BENC_KEM_PUBLIC_KEY_LEN` | 1184 | اندازهٔ کلید عمومی ML-KEM (FIPS 203) |
| `BENC_KEM_SECRET_KEY_LEN` | 2400 | اندازهٔ کلید خصوصی ML-KEM (FIPS 203) |
| `BENC_KEM_CIPHERTEXT_LEN` | 1088 | اندازهٔ ciphertext ML-KEM (FIPS 203) |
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

### کلیدها

```c
benc_kem *benc_kem_new(const char *alg);          /* "ml-kem-768" */
void      benc_kem_free(benc_kem *kem);
int benc_kem_keypair(benc_kem *kem, uint8_t *pk, size_t *pklen,
                     uint8_t *sk, size_t *sklen);
int benc_kem_encapsulate(benc_kem *kem, uint8_t *ct, size_t *ctlen,
                         uint8_t *ss, size_t *sslen,
                         const uint8_t *pk, size_t pklen);
int benc_kem_decapsulate(benc_kem *kem, uint8_t *ss, size_t *sslen,
                         const uint8_t *ct, size_t ctlen,
                         const uint8_t *sk, size_t sklen);
benc_status benc_kem_keygen(void *ctx, uint8_t pk[1184], uint8_t sk[2400]);
benc_status benc_kem_fingerprint(const uint8_t pk[1184], char out_hex[17]);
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

### فایل و پوشه

رمزگذاری فایل و پوشه توسط CLI `benc` ارائه می‌شود (که همان کد و همان
فرمت ظرف `libbenc` را به کار می‌برد). کتابخانه هدر `benc_fs.h` ندارد؛
برای مسیرها از CLI و برای بافرها از API حافظه استفاده کنید.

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
benc_kem.c           adapter ML-KEM (FIPS 203) روی پیاده‌سازی مرجع vendored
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

![Ethereum donation QR code](https://raw.githubusercontent.com/ArdeshirV/benc/refs/heads/main/img/Donation-on-Ethereum-0x6E6465394D14975956cd1BD37ab4E35F2C60300E.png)


Ethereum `0x6E6465394D14975956cd1BD37ab4E35F2C60300E`

Copyright&copy; 2026 [ArdeshirV](mailto:ArdeshirV@protonmail.com), Licensed under Apache License 2.0


