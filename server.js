require('dotenv').config();
const path = require('path');
const fs = require('fs');
const express = require('express');
const fileUpload = require('express-fileupload');
const helmet = require('helmet');
const morgan = require('morgan');
const cookieParser = require('cookie-parser');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');
const PDFDocument = require('pdfkit');

const app = express();
const PORT = process.env.PORT || 8080;
const VAT_PERCENT = parseFloat(process.env.VAT_PERCENT || '5');
const UPLOAD_DIR = process.env.UPLOAD_DIR || 'uploads';
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'data.db');
const JWT_SECRET = process.env.JWT_SECRET || 'change-me-secret';

if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR, { recursive: true });

// DB
const db = new Database(DB_PATH);
db.pragma('foreign_keys = ON');

// Auto-init schema if missing
try {
  const hasEmployees = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='employees'").get();
  if (!hasEmployees) {
    const schema = fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8');
    db.exec(schema);
    console.log('SQLite schema applied.');
  }
} catch (e) {
  console.error('DB init check error:', e);
}

// Bootstrap admin or reset by env
try {
  const DEFAULT_ADMIN_USER = process.env.DEFAULT_ADMIN_USER || 'admin';
  const DEFAULT_ADMIN_PASS = process.env.DEFAULT_ADMIN_PASS || 'admin';
  const RESET_ADMIN_PASS = process.env.RESET_ADMIN_PASS;
  const adminRow = db.prepare("SELECT * FROM employees WHERE role='admin' ORDER BY id ASC LIMIT 1").get();
  if (!adminRow) {
    const hash = bcrypt.hashSync(DEFAULT_ADMIN_PASS, 10);
    db.prepare("INSERT INTO employees (name, phone, username, password_hash, role, active) VALUES (?,?,?,?,?,1)")
      .run('Administrator', '', DEFAULT_ADMIN_USER, hash, 'admin');
    console.log('Bootstrap: created default admin user:', DEFAULT_ADMIN_USER);
  } else if (RESET_ADMIN_PASS) {
    const hash = bcrypt.hashSync(RESET_ADMIN_PASS, 10);
    db.prepare("UPDATE employees SET password_hash=? WHERE id=?").run(hash, adminRow.id);
    console.log('Bootstrap: reset admin password via env.');
  }
} catch (e) { console.error('Bootstrap admin error:', e); }

// Middlewares
app.use(helmet());
app.use(morgan('dev'));
app.use(express.json({ limit: '20mb' }));
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.use(fileUpload({ createParentPath: true }));

// Static
app.use('/', express.static(path.join(__dirname, 'public')));
app.use('/uploads', express.static(path.join(__dirname, UPLOAD_DIR)));

// Auth helpers
function issueToken(user) {
  return jwt.sign({ id:user.id, role:user.role, name:user.name, username:user.username }, JWT_SECRET, { expiresIn: '7d' });
}
function authRequired(req, res, next) {
  let token = null;
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) token = auth.slice(7);
  else if (req.cookies.token) token = req.cookies.token;
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { return res.status(401).json({ error: 'Invalid or expired token' }); }
}
function adminOnly(req,res,next){ if(req.user.role!=='admin') return res.status(403).json({error:'Admin only'}); next(); }

// Auth endpoints
app.post('/api/auth/login', (req, res) => {
  const { username, password } = req.body;
  const row = db.prepare('SELECT * FROM employees WHERE username=? AND active=1').get(username);
  if (!row) return res.status(401).json({ error: 'Invalid credentials' });
  const ok = bcrypt.compareSync(password, row.password_hash);
  if (!ok) return res.status(401).json({ error: 'Invalid credentials' });
  const token = issueToken(row);
  res.cookie('token', token, { httpOnly: true, sameSite: 'lax' });
  res.json({ token, user: { id: row.id, role: row.role, name: row.name, username: row.username } });
});
app.post('/api/auth/logout', (req,res)=>{ res.clearCookie('token'); res.json({ok:true}); });

// Employees
app.get('/api/employees', authRequired, (req,res)=>{
  res.json(db.prepare('SELECT id,name,phone,username,role,active,created_at FROM employees').all());
});
app.post('/api/employees', authRequired, adminOnly, (req,res)=>{
  const { name, phone, username, password, role='staff', active=1 } = req.body;
  if (!name || !username || !password) return res.status(400).json({ error: 'Missing fields' });
  const hash = bcrypt.hashSync(password,10);
  try {
    const info = db.prepare('INSERT INTO employees (name, phone, username, password_hash, role, active) VALUES (?,?,?,?,?,?)')
      .run(name, phone||'', username, hash, role, active?1:0);
    res.json({ id: info.lastInsertRowid });
  } catch(e){ res.status(400).json({ error: e.message }); }
});
app.put('/api/employees/:id', authRequired, adminOnly, (req,res)=>{
  const id = req.params.id;
  const cur = db.prepare('SELECT * FROM employees WHERE id=?').get(id);
  if (!cur) return res.status(404).json({ error: 'Not found' });
  const { name, phone, username, password, role, active } = req.body;
  const hash = password ? bcrypt.hashSync(password,10) : cur.password_hash;
  try {
    db.prepare('UPDATE employees SET name=?, phone=?, username=?, password_hash=?, role=?, active=? WHERE id=?')
      .run(name||cur.name, phone||cur.phone, username||cur.username, hash, role||cur.role, (active!==undefined?(active?1:0):cur.active), id);
    res.json({ ok:true });
  } catch(e){ res.status(400).json({ error: e.message }); }
});
app.delete('/api/employees/:id', authRequired, adminOnly, (req,res)=>{
  db.prepare('DELETE FROM employees WHERE id=?').run(req.params.id);
  res.json({ ok:true });
});

// Services
app.get('/api/services', authRequired, (req,res)=>{
  res.json(db.prepare('SELECT * FROM services').all());
});
app.post('/api/services', authRequired, adminOnly, (req,res)=>{
  const { name, price, active=1 } = req.body;
  const info = db.prepare('INSERT INTO services (name, price, active) VALUES (?,?,?)').run(name, price, active?1:0);
  res.json({ id: info.lastInsertRowid });
});
app.put('/api/services/:id', authRequired, adminOnly, (req,res)=>{
  const id=req.params.id; const cur=db.prepare('SELECT * FROM services WHERE id=?').get(id);
  if(!cur) return res.status(404).json({error:'Not found'});
  const { name, price, active } = req.body;
  db.prepare('UPDATE services SET name=?, price=?, active=? WHERE id=?')
    .run(name||cur.name, (price!==undefined?price:cur.price), (active!==undefined?(active?1:0):cur.active), id);
  res.json({ ok:true });
});
app.delete('/api/services/:id', authRequired, adminOnly, (req,res)=>{
  db.prepare('DELETE FROM services WHERE id=?').run(req.params.id);
  res.json({ ok:true });
});

// Upload helpers
function safeName(n){ return String(n||'').replace(/[^a-zA-Z0-9_.-]/g,'_'); }
function saveUpload(file, prefix) {
  if (!file) return null;
  const fname = `${prefix}-${Date.now()}-${safeName(file.name)}`;
  const p = path.join(UPLOAD_DIR, fname);
  file.mv(p);
  return '/'+path.posix.join('uploads', fname);
}
function saveDataUrlImage(dataUrl, prefix) {
  if (!dataUrl) return null;
  const m = /^data:image\/(png|jpeg);base64,(.+)$/.exec(dataUrl);
  if (!m) return null;
  const ext = m[1] === 'jpeg' ? 'jpg' : m[1];
  const buf = Buffer.from(m[2], 'base64');
  const fname = `${prefix}-${Date.now()}.${ext}`;
  fs.writeFileSync(path.join(UPLOAD_DIR, fname), buf);
  return '/'+path.posix.join('uploads', fname);
}

// Contracts (service-based) + invoice PDF
app.get('/api/contracts', authRequired, (req,res)=>{
  const { from, to, employee_id } = req.query;
  let sql = 'SELECT c.*, s.name AS service_name, e.name AS employee_name FROM contracts c LEFT JOIN services s ON c.service_id=s.id LEFT JOIN employees e ON c.employee_id=e.id WHERE 1=1';
  const params = [];
  if (from) { sql += ' AND date(c.created_at) >= date(?)'; params.push(from); }
  if (to) { sql += ' AND date(c.created_at) <= date(?)'; params.push(to); }
  if (employee_id) { sql += ' AND c.employee_id = ?'; params.push(employee_id); }
  sql += ' ORDER BY c.id DESC';
  res.json(db.prepare(sql).all(...params));
});
app.post('/api/contracts', authRequired, (req,res)=>{
  const b=req.body; const f=req.files||{};
  const sponsor_id_path = saveUpload(f.sponsor_id,'sponsor-id');
  const sponsor_passport_path = saveUpload(f.sponsor_passport,'sponsor-passport');
  const worker_passport_path = saveUpload(f.worker_passport,'worker-passport');
  const worker_residency_path = saveUpload(f.worker_residency,'worker-residency');
  const sponsor_signature_path = saveDataUrlImage(b.sponsor_signature,'sign-sponsor');
  const office_signature_path = saveDataUrlImage(b.office_signature,'sign-office');
  const vat_percent = (b.vat_percent!==undefined)?parseFloat(b.vat_percent):VAT_PERCENT;
  const info = db.prepare(`INSERT INTO contracts
    (service_id, employee_id, sponsor_name, sponsor_phone, sponsor_nationality, sponsor_address,
     sponsor_id_path, sponsor_passport_path, worker_phone, worker_passport_path, worker_residency_path,
     contract_start, contract_end, terms_text, price_before_vat, vat_percent, tax_number, payment_method,
     sponsor_signature_path, office_signature_path)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(b.service_id||null, b.employee_id||null, b.sponsor_name||'', b.sponsor_phone||'', b.sponsor_nationality||'', b.sponsor_address||'',
         sponsor_id_path, sponsor_passport_path, b.worker_phone||'', worker_passport_path, worker_residency_path,
         b.contract_start||null, b.contract_end||null, b.terms_text||'', parseFloat(b.price_before_vat||0), vat_percent,
         b.tax_number||'', b.payment_method||'', sponsor_signature_path, office_signature_path);
  res.json({ id: info.lastInsertRowid });
});
app.put('/api/contracts/:id', authRequired, (req,res)=>{
  const id = req.params.id; const cur=db.prepare('SELECT * FROM contracts WHERE id=?').get(id);
  if(!cur) return res.status(404).json({error:'Not found'});
  const b=req.body; const f=req.files||{};
  const sponsor_id_path = f.sponsor_id ? saveUpload(f.sponsor_id,'sponsor-id') : cur.sponsor_id_path;
  const sponsor_passport_path = f.sponsor_passport ? saveUpload(f.sponsor_passport,'sponsor-passport') : cur.sponsor_passport_path;
  const worker_passport_path = f.worker_passport ? saveUpload(f.worker_passport,'worker-passport') : cur.worker_passport_path;
  const worker_residency_path = f.worker_residency ? saveUpload(f.worker_residency,'worker-residency') : cur.worker_residency_path;
  const sponsor_signature_path = b.sponsor_signature ? saveDataUrlImage(b.sponsor_signature,'sign-sponsor') : cur.sponsor_signature_path;
  const office_signature_path = b.office_signature ? saveDataUrlImage(b.office_signature,'sign-office') : cur.office_signature_path;
  db.prepare(`UPDATE contracts SET
    service_id=?, employee_id=?, sponsor_name=?, sponsor_phone=?, sponsor_nationality=?, sponsor_address=?,
    sponsor_id_path=?, sponsor_passport_path=?, worker_phone=?, worker_passport_path=?, worker_residency_path=?,
    contract_start=?, contract_end=?, terms_text=?, price_before_vat=?, vat_percent=?, tax_number=?, payment_method=?,
    sponsor_signature_path=?, office_signature_path=? WHERE id=?`)
    .run(b.service_id||cur.service_id, b.employee_id||cur.employee_id, b.sponsor_name||cur.sponsor_name, b.sponsor_phone||cur.sponsor_phone,
         b.sponsor_nationality||cur.sponsor_nationality, b.sponsor_address||cur.sponsor_address,
         sponsor_id_path, sponsor_passport_path, b.worker_phone||cur.worker_phone, worker_passport_path, worker_residency_path,
         b.contract_start||cur.contract_start, b.contract_end||cur.contract_end, b.terms_text||cur.terms_text,
         (b.price_before_vat!==undefined?parseFloat(b.price_before_vat):cur.price_before_vat),
         (b.vat_percent!==undefined?parseFloat(b.vat_percent):cur.vat_percent),
         (b.tax_number!==undefined?b.tax_number:cur.tax_number),
         (b.payment_method!==undefined?b.payment_method:cur.payment_method),
         sponsor_signature_path, office_signature_path, id);
  res.json({ ok:true });
});
app.delete('/api/contracts/:id', authRequired, (req,res)=>{
  db.prepare('DELETE FROM contracts WHERE id=?').run(req.params.id);
  res.json({ ok:true });
});

// Reports JSON & CSV
app.get('/api/reports/sales', authRequired, (req,res)=>{
  const { from, to, employee_id, payment_method } = req.query;
  let sql = `SELECT COUNT(*) AS count_contracts, IFNULL(SUM(price_before_vat),0) AS subtotal,
             AVG(vat_percent) AS avg_vat, IFNULL(SUM(price_before_vat*(1+vat_percent/100.0)),0) AS total_with_vat
             FROM contracts WHERE 1=1`;
  const params = [];
  if (from){ sql+=' AND date(created_at)>=date(?)'; params.push(from); }
  if (to){ sql+=' AND date(created_at)<=date(?)'; params.push(to); }
  if (employee_id){ sql+=' AND employee_id=?'; params.push(employee_id); }
  if (payment_method){ sql+=' AND payment_method=?'; params.push(payment_method); }
  const summary = db.prepare(sql).get(...params);
  let empSQL = `SELECT e.name AS employee, COUNT(*) as cnt,
    IFNULL(SUM(c.price_before_vat),0) as subtotal, IFNULL(SUM(c.price_before_vat*(1+c.vat_percent/100.0)),0) as total
    FROM contracts c LEFT JOIN employees e ON c.employee_id=e.id WHERE 1=1`;
  const p2 = [];
  if (from){ empSQL+=' AND date(c.created_at)>=date(?)'; p2.push(from); }
  if (to){ empSQL+=' AND date(c.created_at)<=date(?)'; p2.push(to); }
  if (payment_method){ empSQL+=' AND c.payment_method=?'; p2.push(payment_method); }
  empSQL += ' GROUP BY e.name ORDER BY total DESC';
  const by_employee = db.prepare(empSQL).all(...p2);
  res.json({ summary, by_employee });
});
function sendCSV(res, filename, header, rows){
  res.setHeader('Content-Type','text/csv; charset=utf-8');
  res.setHeader('Content-Disposition',`attachment; filename="${filename}"`);
  const esc=v=>{ if(v==null)return''; const s=String(v).replace(/"/g,'""'); return /[",\n]/.test(s)?`"${s}"`:s; };
  res.write(header.join(',')+'\n');
  rows.forEach(r=>res.write(header.map(k=>esc(r[k]??r[k.toLowerCase()]??'')).join(',')+'\n'));
  res.end();
}
app.get('/api/contracts.csv', authRequired, (req,res)=>{
  const rows = db.prepare(`SELECT id, sponsor_name, sponsor_phone, sponsor_nationality, sponsor_address, worker_phone,
    contract_start, contract_end, price_before_vat, vat_percent, payment_method, tax_number, created_at
    FROM contracts ORDER BY id DESC`).all();
  sendCSV(res,'contracts.csv',['id','sponsor_name','sponsor_phone','sponsor_nationality','sponsor_address','worker_phone','contract_start','contract_end','price_before_vat','vat_percent','payment_method','tax_number','created_at'], rows);
});
app.get('/api/reports/sales.csv', authRequired, (req,res)=>{
  const rows = db.prepare(`SELECT e.name AS employee, COUNT(*) as cnt,
    IFNULL(SUM(c.price_before_vat),0) as subtotal, IFNULL(SUM(c.price_before_vat*(1+c.vat_percent/100.0)),0) as total
    FROM contracts c LEFT JOIN employees e ON c.employee_id=e.id GROUP BY e.name ORDER BY total DESC`).all();
  sendCSV(res,'sales_by_employee.csv',['employee','cnt','subtotal','total'],rows);
});

// Settings
app.get('/api/settings', authRequired, (req,res)=>{ res.json({ vat_percent: VAT_PERCENT }); });

// Invoice PDF for service contracts
app.get('/api/contracts/:id/invoice.pdf', authRequired, (req,res)=>{
  const id = req.params.id;
  const c = db.prepare(`SELECT c.*, s.name AS service_name, e.name AS employee_name
    FROM contracts c LEFT JOIN services s ON c.service_id=s.id LEFT JOIN employees e ON c.employee_id=e.id WHERE c.id=?`).get(id);
  if(!c) return res.status(404).send('Not found');
  const total = (c.price_before_vat*(1+c.vat_percent/100.0)).toFixed(2);
  const hideTaxNumber = (req.query.hideTaxNumber==='1');
  res.setHeader('Content-Type','application/pdf');
  res.setHeader('Content-Disposition',`attachment; filename="invoice-${id}.pdf"`);
  const doc = new PDFDocument({ margin: 40 }); doc.pipe(res);
  doc.fontSize(18).text('سونا للتوظيف', { align:'right' });
  doc.moveDown(0.2); doc.fontSize(12).text(`فاتورة عقد رقم: ${id}`, { align:'right' });
  if (c.tax_number && !hideTaxNumber) doc.text(`الرقم الضريبي: ${c.tax_number}`, { align:'right' });
  doc.moveDown();
  doc.fontSize(12).text(`الخدمة: ${c.service_name||''}`);
  doc.text(`الموظف المسؤول: ${c.employee_name||''}`);
  doc.text(`الكفيل: ${c.sponsor_name||''} — هاتف: ${c.sponsor_phone||''}`);
  doc.text(`الجنسية: ${c.sponsor_nationality||''}`);
  doc.text(`العنوان: ${c.sponsor_address||''}`);
  doc.text(`هاتف الموظف: ${c.worker_phone||''}`);
  doc.text(`مدة العقد: ${c.contract_start||''} → ${c.contract_end||''}`);
  doc.moveDown();
  doc.text(`السعر قبل الضريبة: ${c.price_before_vat}`);
  doc.text(`الضريبة (VAT ${c.vat_percent}%): ${ (c.price_before_vat*(c.vat_percent/100.0)).toFixed(2) }`);
  doc.text(`الإجمالي شامل الضريبة: ${total}`);
  doc.moveDown(); doc.text('الشروط:'); doc.fontSize(10).text((c.terms_text||'').replace(/\r?\n/g,'\n'));
  const signY = doc.y + 10;
  doc.fontSize(12).text('توقيع الكفيل', 60, signY);
  doc.fontSize(12).text('توقيع مكتب سونا', 360, signY);
  const addImage=(p,x,y)=>{ try{ if(p){ const fp=path.join(__dirname,p.replace(/^\//,'')); if(fs.existsSync(fp)) doc.image(fp,x,y,{width:160}); } } catch{} };
  addImage(c.sponsor_signature_path, 40, signY+20); addImage(c.office_signature_path, 340, signY+20);
  doc.end();
});

// Employment contracts + PDF
app.get('/api/employment-contracts', authRequired, (req,res)=>{
  const { from, to } = req.query;
  let sql = 'SELECT * FROM employment_contracts WHERE 1=1';
  const params = [];
  if (from){ sql+=' AND date(created_at)>=date(?)'; params.push(from); }
  if (to){ sql+=' AND date(created_at)<=date(?)'; params.push(to); }
  sql += ' ORDER BY id DESC';
  res.json(db.prepare(sql).all(...params));
});
app.post('/api/employment-contracts', authRequired, (req,res)=>{
  const b=req.body;
  const first_signature_path = saveDataUrlImage(b.first_signature,'emp-first');
  const second_signature_path = saveDataUrlImage(b.second_signature,'emp-second');
  const third_signature_path = saveDataUrlImage(b.third_signature,'emp-third');
  const info = db.prepare(`INSERT INTO employment_contracts
    (second_party_name, second_party_phone, third_party_name, third_party_phone,
     employee_name, profession, monthly_salary, terms_text, contract_start, contract_end,
     first_signature_path, second_signature_path, third_signature_path)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(b.second_party_name||'', b.second_party_phone||'', b.third_party_name||'', b.third_party_phone||'',
         b.employee_name||'', b.profession||'', parseFloat(b.monthly_salary||0), b.terms_text||'',
         b.contract_start||null, b.contract_end||null, first_signature_path, second_signature_path, third_signature_path);
  res.json({ id: info.lastInsertRowid });
});
app.put('/api/employment-contracts/:id', authRequired, (req,res)=>{
  const id=req.params.id; const cur=db.prepare('SELECT * FROM employment_contracts WHERE id=?').get(id);
  if(!cur) return res.status(404).json({error:'Not found'});
  const b=req.body;
  const first_signature_path = b.first_signature ? saveDataUrlImage(b.first_signature,'emp-first') : cur.first_signature_path;
  const second_signature_path = b.second_signature ? saveDataUrlImage(b.second_signature,'emp-second') : cur.second_signature_path;
  const third_signature_path = b.third_signature ? saveDataUrlImage(b.third_signature,'emp-third') : cur.third_signature_path;
  db.prepare(`UPDATE employment_contracts SET
    second_party_name=?, second_party_phone=?, third_party_name=?, third_party_phone=?, employee_name=?, profession=?,
    monthly_salary=?, terms_text=?, contract_start=?, contract_end=?, first_signature_path=?, second_signature_path=?, third_signature_path=? WHERE id=?`)
    .run(b.second_party_name||cur.second_party_name, b.second_party_phone||cur.second_party_phone,
         b.third_party_name||cur.third_party_name, b.third_party_phone||cur.third_party_phone,
         b.employee_name||cur.employee_name, b.profession||cur.profession,
         (b.monthly_salary!==undefined?parseFloat(b.monthly_salary):cur.monthly_salary),
         b.terms_text||cur.terms_text, b.contract_start||cur.contract_start, b.contract_end||cur.contract_end,
         first_signature_path, second_signature_path, third_signature_path, id);
  res.json({ ok:true });
});
app.delete('/api/employment-contracts/:id', authRequired, (req,res)=>{
  db.prepare('DELETE FROM employment_contracts WHERE id=?').run(req.params.id);
  res.json({ ok:true });
});
app.get('/api/employment-contracts/:id/contract.pdf', authRequired, (req,res)=>{
  const id = req.params.id;
  const c = db.prepare('SELECT * FROM employment_contracts WHERE id=?').get(id);
  if(!c) return res.status(404).send('Not found');
  res.setHeader('Content-Type','application/pdf');
  res.setHeader('Content-Disposition',`attachment; filename="employment-contract-${id}.pdf"`);
  const doc = new PDFDocument({ margin: 40 }); doc.pipe(res);
  doc.fontSize(18).text('سونا للتوظيف', { align:'right' });
  doc.moveDown(0.2); doc.fontSize(12).text(`عقد توظيف رقم: ${id}`, { align:'right' });
  doc.moveDown(); doc.fontSize(13).text('بيانات الأطراف', { underline:true }); doc.moveDown(0.5);
  doc.fontSize(12).text('الطرف الأول: سونا للتوظيف');
  doc.text(`الطرف الثاني: ${c.second_party_name||''}${c.second_party_phone ? ' — هاتف: '+c.second_party_phone : ''}`);
  doc.text(`الطرف الثالث: ${c.third_party_name||''}${c.third_party_phone ? ' — هاتف: '+c.third_party_phone : ''}`);
  doc.moveDown(); doc.fontSize(13).text('بيانات الموظف', { underline:true }); doc.moveDown(0.5);
  doc.fontSize(12).text(`الاسم: ${c.employee_name||''}`);
  doc.text(`المهنة: ${c.profession||''}`);
  doc.text(`الراتب الشهري: ${c.monthly_salary!=null?c.monthly_salary:''}`);
  if (c.contract_start || c.contract_end) doc.text(`مدة العقد: ${(c.contract_start||'')} → ${(c.contract_end||'')}`);
  doc.moveDown(); doc.fontSize(13).text('الشروط والأحكام', { underline:true }); doc.moveDown(0.5);
  doc.fontSize(11).text((c.terms_text||'').replace(/\r?\n/g,'\n'), { align:'right' });
  const signY = doc.y + 10;
  doc.fontSize(12).text('توقيع الطرف الأول (سونا للتوظيف)', 60, signY);
  doc.fontSize(12).text('توقيع الطرف الثاني', 60, signY+140);
  doc.fontSize(12).text('توقيع الطرف الثالث', 60, signY+280);
  const addImage=(p,x,y)=>{ try{ if(!p)return; const fp=path.join(__dirname,p.replace(/^\//,'')); if(fs.existsSync(fp)) doc.image(fp,x,y,{width:180}); }catch{}};
  addImage(c.first_signature_path, 60, signY+20);
  addImage(c.second_signature_path, 60, signY+160);
  addImage(c.third_signature_path, 60, signY+300);
  doc.end();
});

// Health & diag
app.get('/healthz',(req,res)=>res.json({ok:true}));
app.get('/diag',(req,res)=>{
  res.json({ node: process.version,
    env: { DB_PATH: process.env.DB_PATH, UPLOAD_DIR: process.env.UPLOAD_DIR, NODE_ENV: process.env.NODE_ENV },
    adminSeeded: !!db.prepare("SELECT 1 FROM employees WHERE role='admin' LIMIT 1").get()
  });
});

// SPA fallback
app.get('*', (req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));

app.listen(PORT, ()=>console.log('Sona app on :'+PORT,'DB_PATH='+DB_PATH,'UPLOAD_DIR='+UPLOAD_DIR));
