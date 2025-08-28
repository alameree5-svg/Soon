# سونا للتوظيف — نسخة v4 (Node 20)

- JWT تسجيل دخول + Bootstrap أدمن (admin/admin).
- خدمات + عقود + فواتير PDF + CSV.
- عقود توظيف بطرف أول ثابت (سونا للتوظيف) + طرف ثانٍ وثالث + PDF + تواقيع رقمية.
- تقارير مبيعات.

## Render
- Build: `npm install`
- Start: `node server.js`
- Disk على `/data`
- Env:
```
NODE_ENV=production
VAT_PERCENT=5
DB_PATH=/data/data.db
UPLOAD_DIR=/data/uploads
JWT_SECRET=<قيمة قوية>
# اختياري لمرة واحدة:
# RESET_ADMIN_PASS=admin
```
