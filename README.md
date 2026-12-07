# NV ProjectLab — Login Page Security Review

> ⚠️ **Təhlükəsizlik qaydası:** Bütün testlər **yalnız lokal mühitdə** (`127.0.0.1` / `localhost`) aparılıb.
> Hər iki tətbiq yalnız `127.0.0.1` ünvanına bağlanır. Yoxlama skripti başqa host-a sorğu göndərməkdən imtina edir.
> Real və ya icazəsiz sistemlərdə heç bir test aparılmayıb.
> `app/vulnerable_login.js` **qəsdən zəif** yazılıb: onu heç vaxt internetə çıxarmayın.

---

## Mündəricat

1. [Layihə haqqında](#1-layihə-haqqında)
2. [Test mühiti](#2-test-mühiti)
3. [Tapılan zəifliklər və risk səviyyələri](#3-tapılan-zəifliklər-və-risk-səviyyələri)
4. [Həll yolları və düzəldilmiş versiya](#4-həll-yolları-və-düzəldilmiş-versiya)
5. [Brute-force qorunması və UX balansı (Kiçik düşünmə hissəsi)](#5-brute-force-qorunması-və-ux-balansı-kiçik-düşünmə-hissəsi)
6. [Yoxlama nəticələri](#6-yoxlama-nəticələri)

---

## 1. Layihə haqqında

### Məqsəd

Tapşırıq sadə bir login sisteminin **təhlükəsizlik analizini** aparmaqdır. Məqsəd hücum etmək deyil.
Məqsəd zəiflikləri görmək, riskləri düzgün qiymətləndirmək və işlək həll yolu göstərməkdir.

Bunun üçün eyni funksionallığa malik **iki login tətbiqi** yazılıb:

| Fayl | Təsvir |
|---|---|
| `app/vulnerable_login.js` | Qəsdən zəif versiya. Real layihələrdə tez-tez rast gəlinən 9 səhv var. Hər biri kodda `VULN-n` ilə işarələnib. |
| `app/secure_login.js` | Düzəldilmiş versiya. Hər zəiflik aradan qaldırılıb və kodda `FIX-n` ilə işarələnib. |
| `app/seed_users.js` | Hər iki tətbiqin istifadə etdiyi **saxta** test hesabları. |
| `Login_Page_Security_Review_Report.pdf` | Bu hesabatın PDF versiyası (README-dən yaradılıb). |
| `tests/verify_findings.py` | Avtomatik yoxlama skripti. Zəif tətbiqdə hər zəifliyi istismar edir, təhlükəsiz tətbiqdə isə eyni hücumun alınmadığını sübut edir. |

### Login sisteminin icmalı

```
Brauzer ──POST /login (username, password)──► Express server ──► SQLite (users cədvəli)
        ◄──── Set-Cookie: session ───────────┘
GET /dashboard  → sessiya cookie-si ilə qorunan səhifə
POST /logout    → sessiyanın bağlanması
```

- **Login səhifəsi** (`GET /`): istifadəçi adı və şifrə formu.
- **Autentifikasiya** (`POST /login`): istifadəçi SQLite bazasında axtarılır və şifrə yoxlanılır.
- **Sessiya**: uğurlu girişdən sonra sessiya ID-si cookie-də saxlanılır.
- **Dashboard** (`GET /dashboard`) və **Logout** (`POST /logout`).

Test hesabları (yalnız lab üçün):

| İstifadəçi | Şifrə | Qeyd |
|---|---|---|
| `admin` | `Adm1n!NVPL-2026` | SQL Injection hədəfi |
| `alice` | `sunshine1` | Qəsdən zəif şifrə: brute-force nümayişi üçün |
| `bob` | `B0b#Lab-Pass` | Paylanmış hücum / challenge nümayişi |
| `charlie` | `Ch@rlie_2026` | UX və cookie testləri |

---

## 2. Test mühiti

### İstifadə olunan texnologiyalar və alətlər

| Komponent | Seçim | Səbəb |
|---|---|---|
| Runtime | **Node.js ≥ 22.13** (yoxlanılıb: v22.20.0) | Daxili `node:sqlite` modulu var, native build tələb olunmur |
| Web framework | **Express 5** | Minimal və geniş yayılmış |
| Verilənlər bazası | **SQLite** (`node:sqlite`, fayl: `app/data/*.db`) | Lokal və quraşdırma tələb etmir |
| Şifrə hash-i | **bcryptjs** (cost 12) | Təmiz JS bcrypt. Windows-da kompilyasiya problemi yaratmır |
| Yoxlama | **Python 3** (yoxlanılıb: 3.13.5), yalnız standart kitabxana | `http.client` + `sqlite3`, əlavə paket lazım deyil |
| Əl ilə yoxlama | Browser DevTools (Network/Application tab), `curl` | Cookie atributlarını və header-ləri görmək üçün |
| ƏS | Windows 11 (Linux/macOS-da da işləyir) | — |

> Burp Suite və ya OWASP ZAP da istifadə edilə bilərdi. Bu layihədə bütün PoC-lər təkrarlana bilən
> Python skriptinə köçürülüb ki, qiymətləndirən şəxs nəticəni bir əmrlə özü yoxlaya bilsin.

### Quraşdırma

```bash
git clone <repo-url> nv-projectlab-login-review
cd nv-projectlab-login-review
npm install          # express + bcryptjs
```

### İşə salma

```bash
# Terminal 1: zəif versiya → http://127.0.0.1:3001
npm run start:vulnerable

# Terminal 2: təhlükəsiz versiya → http://localhost:3002
npm run start:secure
```

Portları dəyişmək üçün `VULN_PORT` və `SECURE_PORT` mühit dəyişənlərindən istifadə edin.
Hər start zamanı baza sıfırdan yaradılır, ona görə də nəticələr həmişə təkrarlanandır.

> Təhlükəsiz versiyanın cookie-si `Secure` atributu daşıyır. Brauzerdə **http://localhost:3002**
> ünvanını açın: brauzerlər `localhost`-u təhlükəsiz kontekst sayır və cookie-ni qəbul edir.
> HTTPS ilə işə salmaq üçün: `TLS_KEY_FILE=key.pem TLS_CERT_FILE=cert.pem npm run start:secure`.

### Avtomatik yoxlama

```bash
npm run verify                 # = python tests/verify_findings.py
```

Skript hər iki tətbiqi özü işə salır, bütün yoxlamaları aparır, nəticə cədvəlini çap edir və tətbiqləri dayandırır.
Bütün gözləntilər ödənəndə çıxış kodu `0` olur. Artıq işləyən tətbiqləri yoxlamaq üçün `--no-start` istifadə edin.

**Lokal qoruyucu:** skript `127.0.0.1`, `localhost` və `::1` xaricində heç bir ünvana qoşulmur:

```
$ python tests/verify_findings.py --no-start --vuln-url http://example.com:80
[ABORT] 'example.com' is not localhost. This script only tests 127.0.0.1 / localhost.
```

---

## 3. Tapılan zəifliklər və risk səviyyələri

Risk səviyyəsi **ehtimal × təsir** prinsipi ilə, OWASP Risk Rating və CVSS məntiqinə uyğun qiymətləndirilib.

| ID | Zəiflik | Risk | OWASP Top 10 (2021) |
|---|---|---|---|
| VULN-1 | SQL Injection | 🔴 **Critical** | A03 Injection |
| VULN-2 | Şifrələrin açıq mətn (hash-siz) saxlanması | 🟠 **High** | A02 Cryptographic Failures |
| VULN-3 | Brute-force / rate-limit qorunmasının olmaması | 🟠 **High** | A07 Identification & Authentication Failures |
| VULN-4 | İstifadəçi adlarının aşkarlanması (User Enumeration) | 🟡 **Medium** | A07 |
| VULN-5 | Reflected XSS | 🟡 **Medium** | A03 Injection |
| VULN-6 | Təhlükəsiz olmayan sessiya / cookie | 🟡 **Medium** | A07 |
| VULN-7 | HTTPS-in olmaması | 🟡 **Medium** | A02 |
| VULN-8 | Məlumat sızması + təhlükəsizlik header-lərinin olmaması | 🟢 **Low** | A05 Security Misconfiguration |
| VULN-9 | Login CSRF (Origin yoxlaması yoxdur) | 🟢 **Low** | A01 Broken Access Control |

---

### VULN-1: SQL Injection · 🔴 Critical

**Nədir?** İstifadəçinin daxil etdiyi məlumat birbaşa SQL sorğusunun mətninə əlavə olunur.
Nəticədə hücumçu sorğunun **məntiqini dəyişə** bilir.

```js
// app/vulnerable_login.js
const sql = `SELECT id, username, role FROM users
             WHERE username = '${username}' AND password = '${password}'`;
user = db.prepare(sql).get();
```

**Sübut (PoC):**

| Username | Password | Nəticə |
|---|---|---|
| `admin' -- ` | istənilən | `-- ` şərtin qalan hissəsini (şifrə yoxlamasını) şərhə çevirir. **Şifrəsiz admin kimi giriş** |
| `' UNION SELECT id, password, role FROM users WHERE username='admin' -- ` | `x` | Səhifədə `Welcome, Adm1n!NVPL-2026!`: **admin-in şifrəsi oğurlanır** |
| `'` | `x` | HTTP 500: SQLite xətası və tam sorğu mətni ekrana çıxır |

```
[PASS] VULN-1 auth bypass with username "admin' -- " -> HTTP 200, logged in as admin: True
[PASS] VULN-1 UNION extraction -> admin password leaked in page: 'Adm1n!NVPL-2026'
```

**Təsir:** Autentifikasiyanın tam yan keçilməsi, bütün bazanın oxunması (şifrələr, şəxsi məlumatlar),
DBMS-dən asılı olaraq məlumatların dəyişdirilməsi və ya silinməsi. Hücum autentifikasiyasız, uzaqdan və
asanlıqla avtomatlaşdırıla bilər (sqlmap). Buna görə risk **Critical**-dır.

---

### VULN-2: Şifrələrin açıq mətn saxlanması · 🟠 High

**Nədir?** `users.password` sütununda şifrələr olduğu kimi saxlanılır.

```js
insertUser.run(u.username, u.password, u.role); // hash yoxdur
```

**Sübut:** Bazanı oxumaq kifayətdir (`sqlite3 app/data/vulnerable.db "SELECT * FROM users"`).
VULN-1-dəki UNION hücumu da bunu uzaqdan göstərir:

```
[PASS] VULN-2 users.password column == plaintext for 4/4 accounts (e.g. alice -> 'sunshine1')
```

**Təsir:** Baza sızanda (SQLi, backup, insider, səhv konfiqurasiya) **bütün** şifrələr dərhal ələ keçir.
İnsanlar eyni şifrəni başqa yerlərdə də işlətdiyinə görə zərər bu sistemlə məhdudlaşmır
(*credential stuffing*). Ayrıca istismar oluna bilmir, başqa bir sızma tələb edir, ona görə risk **High**-dır, Critical yox.

---

### VULN-3: Brute-force qorunmasının olmaması · 🟠 High

**Nədir?** `/login` endpoint-i neçə sorğu gəlməsindən asılı olmayaraq hər cəhdi emal edir.
Gecikmə, limit və ya əlavə yoxlama yoxdur.

**Sübut:** 34 sözlük "ən çox istifadə olunan şifrələr" siyahısı ilə `alice` hesabına hücum:

```
[PASS] VULN-3 31 guesses in 0.37s (~5,042/min, 0 throttled) -> password found: 'sunshine1'
```

Bir maşından, bir axınla dəqiqədə ~5 000 cəhd alınır. Paralel sorğularla bu rəqəm daha da böyüyür.

**Təsir:** Zəif şifrəli hesablar dəqiqələr ərzində ələ keçirilir. Sızmış şifrə bazaları ilə
(*credential stuffing*) kütləvi hücum mümkündür. VULN-4 ilə birləşəndə hücumçu əvvəlcə hansı istifadəçilərin
mövcud olduğunu öyrənir, sonra yalnız onlara hücum edir.

---

### VULN-4: İstifadəçi adlarının aşkarlanması (User Enumeration) · 🟡 Medium

**Nədir?** Mövcud olmayan istifadəçi ilə səhv şifrə üçün **fərqli** mesajlar qaytarılır:

```
[PASS] VULN-4 unknown user -> "User nosuchuser does not exist." | known user -> "Incorrect password for user charlie."
```

**Təsir:** Hücumçu etibarlı istifadəçi adlarının siyahısını toplayır. Bu siyahı brute-force, phishing və
password spraying hücumlarını xeyli effektiv edir. Özü birbaşa giriş vermir, ona görə **Medium**-dur.

---

### VULN-5: Reflected XSS · 🟡 Medium

**Nədir?** İstifadəçi adı xəta mesajında **escape edilmədən** HTML-ə yazılır:

```js
`<p class="error">User <b>${username}</b> does not exist.</p>`
```

**Sübut:** `username=<script>alert(document.cookie)</script>` göndərildikdə skript cavabda olduğu kimi qayıdır və brauzerdə icra olunur.

**Təsir:** Hücumçu öz saytında avtomatik göndərilən gizli forma (POST) hazırlayır. Qurban həmin sayta daxil olanda
zərərli JavaScript login domenində icra olunur. Cookie-də `HttpOnly` olmadığı üçün (VULN-6) **sessiya oğurlana bilər**,
həmçinin saxta login forması göstərilib şifrələr toplana bilər. İstifadəçi qarşılıqlı əlaqəsi tələb olunduğu
üçün **Medium**-dur.

---

### VULN-6: Təhlükəsiz olmayan sessiya / cookie · 🟡 Medium

**Nədir?**

```js
const sid = Math.random().toString(36).slice(2);       // kriptoqrafik deyil, ~10-11 simvol
res.setHeader('Set-Cookie', `session=${sid}; Path=/`); // HttpOnly, Secure, SameSite yoxdur
```

- `Math.random()` kriptoqrafik təsadüfi generator (CSPRNG) deyil, onun çıxışı proqnozlaşdırıla bilər.
- `HttpOnly` yoxdur, ona görə JavaScript (XSS) cookie-ni oxuya bilir.
- `Secure` yoxdur, ona görə cookie HTTP üzərindən də göndərilir.
- `SameSite` yoxdur, ona görə cookie cross-site sorğulara əlavə olunur (CSRF).
- Sessiyanın müddəti yoxdur, logout zamanı server tərəfdə məhv edilmir, login zamanı yenilənmir (session fixation).

```
[PASS] VULN-6 Set-Cookie: 'session=8p1pze3c26v; Path=/' -> missing httponly, secure, samesite; token 11 chars from Math.random()
```

**Təsir:** Sessiyanın oğurlanması (session hijacking), XSS ilə birlikdə hesabın ələ keçirilməsi.

---

### VULN-7: HTTPS-in olmaması · 🟡 Medium

**Nədir?** Tətbiq yalnız açıq HTTP ilə işləyir. HSTS header-i yoxdur, cookie `Secure` deyil.

**Təsir:** Eyni şəbəkədəki hücumçu (ictimai Wi-Fi, MITM) şifrəni və sessiya cookie-sini açıq mətn şəklində görə bilər.
Lokal lab-da risk aşağıdır, lakin real yerləşdirmədə bu **High** səviyyəsinə qalxır. Ümumi qiymət: **Medium**.

---

### VULN-8: Məlumat sızması və təhlükəsizlik header-lərinin olmaması · 🟢 Low

**Nədir?**

- SQL xətası və tam sorğu mətni istifadəçiyə göstərilir. Bu, SQLi-ni xeyli asanlaşdırır.
- `X-Powered-By: Express` texnologiya yığınını açır.
- `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options` header-ləri yoxdur, ona görə
  clickjacking mümkündür və XSS-ə qarşı əlavə müdafiə qatı yoxdur.

```
[PASS] VULN-8 X-Powered-By: 'Express'; missing: content-security-policy, x-frame-options, x-content-type-options
```

**Təsir:** Özü birbaşa zərər vermir, digər hücumları asanlaşdırır. Buna görə **Low**-dur.

---

### VULN-9: Login CSRF · 🟢 Low

**Nədir?** `/login` başqa saytdan gələn POST sorğusunu (`Origin: http://attacker.invalid`) qəbul edir.

**Təsir:** Hücumçu qurbanı **öz hesabına** daxil edə bilər. Qurban sonra həmin hesabda həssas məlumat daxil
etsə, hücumçu onu görür. Ssenari məhdud olduğu üçün **Low**-dur.

---

## 4. Həll yolları və düzəldilmiş versiya

Düzəldilmiş versiya: **`app/secure_login.js`**. Hər düzəlişin yanında `FIX-n` şərhi var.

### FIX-1: Parameterized query (prepared statement)

**❌ Zəif:**

```js
db.prepare(`... WHERE username = '${username}' AND password = '${password}'`).get()
```

**✅ Təhlükəsiz:**

```js
const findUserByName = db.prepare(
  'SELECT id, username, password_hash, role FROM users WHERE username = ?');
const user = findUserByName.get(username);
```

Parametr (`?`) sorğu mətnindən ayrı ötürülür. Baza onu həmişə **məlumat** kimi qəbul edir, SQL kodu kimi heç vaxt.
Şifrə artıq SQL-də müqayisə olunmur, tətbiqdə bcrypt ilə yoxlanılır. Əlavə olaraq uzunluq yoxlaması aparılır
(username ≤ 64, şifrə ≤ 72 bayt) və DB xətası istifadəçiyə göstərilmir.

### FIX-2: bcrypt ilə hash

**❌ Zəif:**

```js
insertUser.run(username, password, role);
// ...
WHERE password = '${password}'
```

**✅ Təhlükəsiz:**

```js
insertUser.run(username, bcrypt.hashSync(password, 12), role);
// ...
const ok = await bcrypt.compare(password, user.password_hash);
```

- **bcrypt** qəsdən yavaşdır (cost 12 ≈ 250–400 ms), ona görə offline sındırma çox bahalı olur.
- Hər şifrənin **öz salt**-ı var: eyni şifrələr fərqli hash verir, rainbow table işləmir.
- MD5/SHA-256 kimi sürətli və salt-sız hash-lər **həll deyil**: GPU ilə saniyədə milyardlarla yoxlanılır.
- Yeni layihələrdə **Argon2id** də yaxşı seçimdir.

```
[PASS] VULN-2 all 4 rows are bcrypt cost-12 hashes, salted (all distinct): True; e.g. alice -> $2b$12$lUekvNle…
```

### FIX-3: Brute-force qorunması

Ətraflı izah [5-ci bölmədədir](#5-brute-force-qorunması-və-ux-balansı-kiçik-düşünmə-hissəsi). Kodun qısa xülasəsi:

```js
const gate = limiter.check(userKey, ip);          // 1) şifrəyə baxmazdan ƏVVƏL
if (gate.blocked) {                               //    → 429 + Retry-After (oracle yoxdur)
  res.set('Retry-After', String(gate.retryAfterSec));
  return res.status(429).send(...);
}
if (gate.challengeRequired && !challenge.verify(...))  // 2) adaptiv yoxlama (lockout yox)
  return res.status(401).send(loginPage({ challenge: challenge.issue(userKey) }));
limiter.recordAttempt(userKey, ip);               // 3) bcrypt-dən ƏVVƏL sayılır (race yoxdur)
const ok = await bcrypt.compare(password, user ? user.password_hash : DUMMY_HASH);
if (ok) limiter.recordSuccess(userKey, ip);       // 4) uğurda sayğac sıfırlanır
```

### FIX-4: Ümumi xəta mesajı + bərabər vaxt

**❌ Zəif:**

```js
exists ? `Incorrect password for user ${u}`
       : `User ${u} does not exist.`
```

**✅ Təhlükəsiz:**

```js
const GENERIC_ERROR = 'Invalid username or password.';
// istifadəçi olmasa belə bcrypt işləyir:
await bcrypt.compare(password, user ? user.password_hash : DUMMY_HASH);
```

Mesaj, HTTP status (401) və **cavab müddəti** eynidir. `DUMMY_HASH` olmasaydı, mövcud olmayan istifadəçi üçün
cavab ~0 ms, mövcud olan üçün ~400 ms çəkərdi (timing-based enumeration).

```
[PASS] VULN-4 identical message {'Invalid username or password.'} + status {401}; avg time unknown=413ms vs known=450ms
```

### FIX-5: Output encoding + CSP

**❌ Zəif:**

```js
`User <b>${username}</b> ...`
```

**✅ Təhlükəsiz:**

```js
const escapeHtml = s => String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
`value="${escapeHtml(username)}"`
// + Content-Security-Policy: default-src 'none'; style-src 'self'; ...
```

Escape etmək əsas müdafiədir. CSP isə ikinci qatdır: escape bir yerdə unudulsa belə, inline skriptlər icra olunmur.
Real layihədə avtomatik escape edən template engine (EJS `<%= %>`, Handlebars, React) istifadə etmək daha etibarlıdır.

### FIX-6: Təhlükəsiz sessiya

**❌ Zəif:**

```js
const sid = Math.random().toString(36).slice(2);
`session=${sid}; Path=/`
```

**✅ Təhlükəsiz:**

```js
const sid = crypto.randomBytes(32).toString('base64url'); // 256 bit CSPRNG
`__Host-sid=${sid}; Path=/; HttpOnly; Secure; SameSite=Strict`
```

- Login zamanı köhnə sessiya silinir və yeni ID verilir (**session fixation**-a qarşı).
- Sessiya 15 dəqiqə fəaliyyətsizlikdən və ya 8 saatdan sonra (mütləq limit) bitir.
- Logout sessiyanı **server tərəfdə** məhv edir.
- `__Host-` prefiksi cookie-nin yalnız `Secure`, `Path=/` və domensiz təyin oluna biləcəyinə zəmanət verir.

### FIX-7: HTTPS

- Tətbiq `TLS_KEY_FILE` / `TLS_CERT_FILE` verildikdə HTTPS ilə işləyir və `Strict-Transport-Security` göndərir.
- Production-da adətən TLS reverse proxy-də (Nginx, Caddy, cloud load balancer) bitirilir və HTTP → HTTPS redirect qurulur.
- Cookie həmişə `Secure` atributu daşıyır, ona görə şifrələnməmiş kanalla göndərilmir.

### FIX-8: Header-lər və xəta idarəsi

```js
app.disable('x-powered-by');
res.set({
  'Content-Security-Policy': "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
  'X-Frame-Options': 'DENY', 'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store', ...
});
// 500 → ümumi mesaj; detallar yalnız server log-unda
```

### FIX-9: CSRF qorunması

`SameSite=Strict` cookie və POST sorğularında `Origin` / `Sec-Fetch-Site` yoxlaması tətbiq olunub.
Başqa saytdan gələn sorğu **403** alır. Daha mürəkkəb formlar üçün sinxronlaşdırılmış CSRF token da əlavə edilə bilər.

---

## 5. Brute-force qorunması və UX balansı (Kiçik düşünmə hissəsi)

> **Sual:** Hücumçu eyni hesaba dəqiqədə 1000 dəfə şifrə yoxlayırsa, bunun qarşısını necə alardınız?
> İstifadəçi təcrübəsini pozmadan necə qoruyardınız?

### Qısa cavab

**Bir qayda yox, bir neçə qat.** Limit istifadəçi adı ilə IP-nin **cütü** üzrə qoyulur. Bu limit
**eksponensial gecikmə** (progressive delay) ilə tətbiq olunur. Bir hesaba çoxlu fərqli IP-dən hücum gələndə
hesab **bloklanmır**, əlavə yoxlama (CAPTCHA/challenge) tələb olunur. Real istifadəçi bir-iki dəfə səhv yazsa,
heç nə hiss etmir.

### Nəyi niyə seçdim

| Qat | Açar | Qayda (kodda) | Qarşısını aldığı hücum | UX-ə təsiri |
|---|---|---|---|---|
| 1. Progressive delay | `username + IP` | İlk 3 səhv pulsuzdur. Sonra 1s → 2s → 4s → 8s … (maks. 15 dəq) gözləmə tələb olunur, `429 + Retry-After` qaytarılır | Bir hesaba tək mənbədən sürətli brute-force | 1–3 səhvdə heç bir təsir yoxdur. Sonra qısa və aydın "N saniyə gözləyin" mesajı göstərilir |
| 2. Adaptiv challenge | `username` (bütün IP-lər) | 15 dəq ərzində 5 səhvdən sonra giriş üçün challenge (real layihədə Turnstile/hCaptcha) tələb olunur | **Paylanmış** hücum: botnet, IP rotasiyası | Yalnız hücum altındakı hesabda bir dəfəlik yoxlama. Hesab bloklanmır |
| 3. IP limiti | `IP` (bütün hesablar) | 15 dəq ərzində 30 səhvdən sonra 429 | **Password spraying**: bir IP-dən çox hesaba 1-2 şifrə | Normal istifadəçi bu həddə çatmır |
| 4. Yavaş hash | — | bcrypt cost 12 | Hər cəhdin CPU qiyməti artır | ~0.3 s, istifadəçi üçün hiss olunmur |
| 5. Ümumi mesaj | — | Bütün uğursuz cəhdlərdə eyni cavab | Enumeration sayəsində hədəf seçilməsi | Neytral |

**Detallar:**

- **Limit bcrypt-dən əvvəl yoxlanılır.** Bloklanmış sorğu şifrəni ümumiyyətlə yoxlamır. Hücumçu blok zamanı
  düzgün şifrəni tapsa belə 429 alır və şifrənin doğru olub-olmadığını bilmir (**oracle yoxdur**). Bloklanmış
  sorğular CPU sərf etmədiyi üçün DoS riski də azalır.
- **Cəhd bcrypt-dən əvvəl sayılır** (pessimistic counting). 100 paralel sorğu göndərilsə belə, yalnız ilk 4-ü
  emal olunur, qalanları dərhal 429 alır. Race condition yoxdur.
- **Uğurlu giriş həmin (istifadəçi, IP) cütünün sayğacını sıfırlayır.** Real istifadəçi bir dəfə düzgün
  daxil olandan sonra tam "təmiz" vəziyyətə qayıdır.
- `X-Forwarded-For` **etibar edilmir.** Əks halda hücumçu header-i dəyişməklə limiti keçərdi.
  Reverse proxy arxasında yalnız proxy-nin təyin etdiyi IP istifadə olunmalıdır.

### Rəqəmlərlə nəticə

Tək IP-dən bir hesaba: 4 cəhd dərhal emal olunur, sonra t = 1, 3, 7, 15, 31 saniyələrdə bir cəhd mümkündür.
Yəni **dəqiqədə ~9 cəhd**, sonrakı dəqiqələrdə isə daha az (gecikmə ikiqat artır, maks. 15 dəq).
Hesab üzrə 5 səhvdən sonra hər cəhd üçün challenge tələb olunur, bu da avtomatlaşdırmanı əlavə bahalaşdırır.

```
Zəif tətbiq :  ~5 000 cəhd/dəq, şifrə 0.4 saniyədə tapıldı
Təhlükəsiz  :  31 cəhddən 4-ü emal olundu, 27-si 429 aldı; düzgün şifrə qəbul edilmədi
               5 fərqli IP-dən hücum → hesab bloklanmadı, real istifadəçi challenge həll edib daxil oldu
               2 dəfə səhv yazan real istifadəçi → dərhal daxil oldu (303 → /dashboard)
```

### Niyə sərt account lockout istifadə etmədim?

"5 səhvdən sonra hesabı 30 dəqiqəlik bağla" ən çox rast gəlinən həlldir, amma ciddi çatışmazlığı var:

1. **DoS riski.** Hücumçu hesabı bağlamaq üçün şifrəni bilməli deyil. Qəsdən 5 səhv şifrə göndərməklə
   istənilən istifadəçinin (məs. CEO və ya support) hesabını bağlaya bilər. VULN-4-dəki kimi
   enumeration ilə birləşəndə **bütün istifadəçiləri sistemdən çıxarmaq** mümkündür.
2. **Real istifadəçi cəzalandırılır.** Günahı olmayan istifadəçi işləyə bilmir və support-a müraciət edir.
3. **Paylanmış hücuma qarşı lazım deyil.** Challenge eyni qorunmanı istifadəçini bloklamadan təmin edir.

Bunun əvəzinə: **gecikmə** (müvəqqəti və qısa) + **challenge** (bloklamır, yalnız botu dayandırır) + **monitorinq**.

### UX-i qorumaq üçün əlavə tövsiyələr

- **Aydın mesaj:** "Çox sayda uğursuz cəhd. 4 saniyə sonra yenidən cəhd edin." İstifadəçi nə baş verdiyini
  və nə qədər gözləyəcəyini bilir.
- **Tanınmış cihaz (device cookie):** əvvəllər uğurla daxil olmuş brauzer imzalı cookie alır. Həmin cihaz
  hücum zamanı da challenge-siz daxil ola bilər (OWASP "Device Cookies" yanaşması).
- **MFA (TOTP / WebAuthn / passkeys):** şifrə tapılsa belə hesab qorunur. Ən effektiv müdafiədir.
- **Bildiriş:** şübhəli cəhdlər barədə istifadəçiyə e-poçt ("Hesabınıza 50 uğursuz giriş cəhdi oldu").
- **Sızmış şifrə yoxlaması** (HaveIBeenPwned k-anonymity API): `sunshine1` kimi şifrələr qeydiyyatda qəbul edilmir.
- **Monitorinq və alert:** 429 və challenge statistikası SIEM-ə göndərilir.
- **Çox instansiyalı mühitdə** sayğaclar yaddaşda yox, **Redis**-də saxlanılır. Əks halda hər server öz limitini sayar.
- **Kənar qat:** WAF / reverse proxy rate-limit (Cloudflare, Nginx `limit_req`) tətbiqə çatmamış kütləvi trafiki kəsir.

---

## 6. Yoxlama nəticələri

`npm run verify` əmrinin real çıxışı (Windows 11, Node v22.20.0, Python 3.13.5):

```
=== SUMMARY ===============================================================
ID      Finding                                  Risk      Vulnerable app   Secure app
----------------------------------------------------------------------------------------
VULN-1  SQL Injection                            Critical  EXPLOITABLE      MITIGATED
VULN-2  Plain-text password storage              High      EXPLOITABLE      MITIGATED
VULN-3  No brute-force protection                High      EXPLOITABLE      MITIGATED
VULN-4  User enumeration                         Medium    EXPLOITABLE      MITIGATED
VULN-5  Reflected XSS                            Medium    EXPLOITABLE      MITIGATED
VULN-6  Insecure session / cookie                Medium    EXPLOITABLE      MITIGATED
VULN-7  No HTTPS / transport security            Medium    EXPLOITABLE      MITIGATED
VULN-8  Info disclosure + missing sec. headers   Low       EXPLOITABLE      MITIGATED
VULN-9  Login CSRF (no Origin check)             Low       EXPLOITABLE      MITIGATED
----------------------------------------------------------------------------------------
Checks passed: 26/26  ->  ALL EXPECTATIONS MET
```

### Məhdudiyyətlər (dürüst qeyd)

- Challenge sadə riyazi sualdır. Real CAPTCHA-nın (Turnstile/hCaptcha) offline əvəzedicisidir, botlara qarşı özü güclü deyil.
- Rate-limit sayğacları yaddaşda saxlanılır: server restart olunanda sıfırlanır və bir instansiya üçün nəzərdə tutulub.
- VULN-7 lokal lab-da HTTP ilə yoxlanılıb. HTTPS kodu mövcuddur (`TLS_KEY_FILE`/`TLS_CERT_FILE`), lakin avtomatik testdə sertifikat yaradılmır.
- MFA, şifrə sıfırlama və qeydiyyat axınları bu tapşırığın əhatəsinə daxil deyil.

### Layihə strukturu

```
nv-projectlab-login-review/
├── app/
│   ├── vulnerable_login.js   # qəsdən zəif versiya (VULN-1..9)
│   ├── secure_login.js       # düzəldilmiş versiya (FIX-1..9)
│   ├── seed_users.js         # saxta test hesabları
│   └── data/                 # işləyərkən yaranır (SQLite + log), git-ə daxil deyil
├── tests/
│   └── verify_findings.py    # yalnız localhost: PoC + mitigation yoxlaması
├── package.json
├── README.md
└── Login_Page_Security_Review_Report.pdf   # bu README-nin PDF versiyası
```
