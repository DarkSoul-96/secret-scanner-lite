# secret-scanner-lite

> **Disclosure / إفصاح:** This project was built with AI assistance under
> Mohamed's supervision and review — it was not hand-written by him.
> هذا المشروع بُني بمساعدة الذكاء الاصطناعي وتحت إشراف محمد ومراجعته،
> ولم يكتبه بيده.

A dependency-free Python CLI that scans a folder for likely leaked secrets —
API keys, tokens, passwords, private-key blocks — and reports each hit as
`file:line` with the secret **redacted**. It is strictly read-only: it never
modifies, moves, or deletes anything it scans, and it never prints a matched
secret in full.

أداة سطر أوامر ببايثون، بلا أي مكتبات خارجية، تفحص مجلدًا بحثًا عن أسرار
قد تكون تسرّبت — مفاتيح API أو توكنات أو كلمات مرور أو مفاتيح خاصة — وتبلّغ
عن كل نتيجة بصيغة `الملف:السطر` مع **إخفاء السر نفسه**. الأداة للقراءة فقط:
لا تعدّل ولا تنقل ولا تحذف أي شيء تفحصه، ولا تطبع أي سر مكتشف كاملًا أبدًا.

## What it detects / ما الذي تكشفه؟

- AWS access key IDs (`AKIA…` / `ASIA…`)
- GitHub tokens (`ghp_…`, fine-grained `github_pat_…`)
- OpenAI-style API keys (`sk-…`), Slack tokens (`xox…`), Google API keys (`AIza…`)
- Private-key blocks (`-----BEGIN … PRIVATE KEY-----`)
- JWTs, `Bearer …` tokens, and URLs with an embedded password
- Generic assignments such as `api_key = "…"`, `password = "…"`,
  `client_secret: "…"` — while ignoring obvious placeholders
  (`your-api-key-here`, `changeme`, `example-…`) and environment lookups
  (`os.environ[...]`, `process.env.…`)

تكشف الأداة أيضًا التعيينات العامة مثل `api_key = "…"` و`password = "…"`،
مع تجاهل القيم الواضح أنها أمثلة (`your-api-key-here`، `changeme`) وقراءات
متغيرات البيئة.

It automatically skips `.git`, virtualenvs, `node_modules`, caches, binary
files, symlinks, and files larger than 1 MB (configurable).

## Usage / الاستخدام

Requires Python 3.9+. Nothing to install.

```bash
# Scan the current folder / فحص المجلد الحالي
python3 secret_scanner_lite.py

# Scan a specific folder or file / فحص مجلد أو ملف معيّن
python3 secret_scanner_lite.py path/to/project

# Machine-readable output / مخرجات بصيغة JSON
python3 secret_scanner_lite.py --json path/to/project

# Skip extra names, or raise the size limit
python3 secret_scanner_lite.py --exclude fixtures --max-size 5000000 .
```

Example output / مثال على المخرجات:

```text
config.py:12: [generic-secret-assignment] ***REDACTED***
deploy.sh:4: [aws-access-key-id] ***REDACTED***
```

## Exit codes / أكواد الخروج

| Code | Meaning |
| ---- | ------- |
| `0`  | No likely secrets found / لم يُعثر على أسرار محتملة |
| `1`  | At least one likely secret found / وُجد سر محتمل واحد على الأقل |
| `2`  | Usage error (e.g. the path does not exist) / خطأ في الاستخدام |

That makes it easy to use as a pre-commit or CI gate:

```bash
python3 secret_scanner_lite.py . || echo "Possible secret leak — check before committing."
```

## If it finds something / لو وجدت شيئًا

1. **Rotate the credential first** — once a secret has been in a file or a
   commit, treat it as compromised even after deleting it.
2. Remove it from the code and load it from an environment variable instead.
3. Purge it from version-control history if it was ever committed.

أول خطوة دائمًا: **غيّر السر نفسه (rotate)**، لأن أي سر ظهر في ملف أو كوميت
يُعتبر مكشوفًا حتى بعد حذفه. ثم احذفه من الكود واقرأه من متغير بيئة، ونظّف
تاريخ Git إن كان قد دخل فيه.

## Limitations / حدود الأداة

This is a lightweight pattern matcher, not a guarantee. It can miss secrets
that don't match its patterns and can flag harmless strings that merely look
like credentials. Use it as a fast first line of defence, alongside your
platform's built-in secret scanning — not as a replacement for it.

هذه الأداة فحص خفيف بالأنماط، وليست ضمانًا كاملًا؛ قد تفوتها أسرار لا تطابق
أنماطها، وقد تنبّه على نصوص بريئة تشبه الأسرار. استخدمها خط دفاع أول سريعًا
إلى جانب فحص الأسرار المدمج في منصتك، لا بديلًا عنه.

## Tests / الاختبارات

```bash
python3 -m unittest discover -s tests -v
```

## License / الترخيص

MIT — see [LICENSE](LICENSE).
