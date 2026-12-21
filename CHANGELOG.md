# Changelog — SentinelX AI

บันทึกการเปลี่ยนแปลงและเกณฑ์ตรวจรับ (Acceptance Criteria) ของแต่ละรอบการพัฒนา

---

## [R0.2.1] — Security Hardening (Current)

เป้าหมาย: ปิดประเด็นความมั่นคงปลอดภัยระดับ P0 / P1 / P2 จากผลตรวจ R0.2 ก่อนเริ่มพัฒนา **R0.3 Windows Agent** โดยคง UI และโมดูลทั้งหมดไว้ครบถ้วน

### สิ่งที่ปรับปรุง
- **P0 — Production First-Run Setup Lock**:
  - ในโหมด `production` บังคับปฏิเสธการบูต (`assertProductionConfig`) หากยังไม่มี `ADMIN_BOOTSTRAP_PASSCODE` และไม่มีบัญชี Admin
  - ปิดเส้นทาง `POST /api/auth/setup` ด้วย `403 Forbidden` และคืนค่า `productionSetupLocked: true` ใน `GET /api/auth/status`
  - อัปเดตหน้า `AuthGate` ให้ซ่อนฟอร์มตั้งค่าเมื่อ `productionSetupLocked === true` พร้อมคำแนะนำสำหรับผู้ดูแลระบบ
- **P1 — Trusted Proxy & Anti-Spoofing Client IP**:
  - เลิกอ่าน `X-Forwarded-For` โดยตรง เปลี่ยนเป็น `req.ip` ของ Express ควบคุมผ่าน `TRUST_PROXY` (ค่าเริ่มต้น `false`)
  - ป้องกันการปลอม Header `X-Forwarded-For` เพื่อหลบเลี่ยง Rate Limiter
- **P1 — Stable Session Secret Enforcement**:
  - ในโหมด `production` บังคับกำหนด `SESSION_SECRET` (ความยาวอย่างน้อย 32 ตัวอักษร) แบบ Fail-Closed
  - คงค่าสุ่มในหน่วยความจำ (`crypto.randomBytes(32)`) เฉพาะโหมด Dev/Preview (ไม่เก็บ `SESSION_SECRET` ไว้ใน `.env.example`)
- **P1 — Append-Only NDJSON Audit Ledger & Checkpoint Anchor**:
  - เพิ่ม `src/server/auditLedger.ts` บันทึก Audit แบบ Append-Only NDJSON (`data/sentinelx-audit.ndjson`) พร้อมลำดับ `seq` และ SHA-256 Hash Chain จาก Genesis Hash
  - แยกไฟล์ Checkpoint Anchor (`data/sentinelx-audit-checkpoint.json`) เพื่อตรวจจับการแก้ไขข้อมูลหรือตัดทอนท้ายไฟล์
  - รองรับตัวเลือก `AUDIT_CHECKPOINT_WEBHOOK_URL` แบบ HTTPS เท่านั้น (บล็อก Private/Loopback/Metadata/Internal hosts)
  - `POST /api/state/reset` จะไม่ลบประวัติ Audit Ledger
  - ปรับปรุงหน้า `SecurityAccessModal` แท็บ Audit Integrity ให้แสดง `Ledger Entries`, `Checkpoint Anchor` และสถานะ `External Anchor`
- **P2 — Reproducibility, Packaging & Docs**:
  - ย้ายไฟล์ `src/data/seedData.ts` → `src/fixtures/seedData.ts` และปรับ `.gitignore` จาก `data/` เป็น `/data/` เพื่อให้ `seedData.ts` ติดไปกับการ Export ZIP / GitHub ทุกครั้ง (ไม่ถูกคัดออกเพราะชื่อโฟลเดอร์ `data`)
  - เปลี่ยน `package.json` `"name"` จาก `"react-example"` เป็น `"sentinelx-ai"` และ `"version"` เป็น `"0.2.1"`
  - อัปเดตหมายเหตุเรื่อง Lockfile อย่างตรงไปตรงมา (มี `bun.lock` อยู่ใน Workspace แต่หาก ZIP Export ไม่รวม lockfile ให้สร้างและ commit `bun.lock` หรือ `package-lock.json` ใน Repository ของคุณ)
  - ปรับตัวเลขการทดสอบอัตโนมัติใน `README.md` ให้ตรงกับผลรันจริง (**34 tests**) และเพิ่มไฟล์ `CHANGELOG.md` นี้

### Acceptance Criteria (R0.2.1)
- [x] Production boot throws หากไม่มี `SESSION_SECRET` (>= 32 chars) หรือไม่มี `ADMIN_BOOTSTRAP_PASSCODE` / Admin user
- [x] Production HTTP `POST /api/auth/setup` ตอบ `403` และ `GET /api/auth/status` รายงาน `productionSetupLocked: true`
- [x] การส่ง `X-Forwarded-For` ปลอมไม่ทำให้หลบ Auth Rate Limit (`429`) ได้เมื่อ `TRUST_PROXY=false`
- [x] `AuditLedger.verify()` ตรวจพบทั้งการแก้ไข payload, การตัดทอนท้ายไฟล์ (tail truncation) และการลบบรรทัดแรก
- [x] `validateExternalAnchorUrl()` อนุญาตเฉพาะ `https://` ที่ไม่ใช่ Private/Loopback/Metadata
- [x] `POST /api/state/reset` รักษาประวัติ Audit Ledger และ Checkpoint Integrity ให้สมบูรณ์ (`totalEntries` เพิ่มขึ้น, `checkpointMatched: true`, `chainValid: true`)
- [x] `src/fixtures/seedData.ts` ไม่อยู่ใต้โฟลเดอร์ชื่อ `data/` และแสดงผลในไฟล์ทรีครบถ้วน พร้อม `package.json` ชื่อ `sentinelx-ai`
- [x] ชุดทดสอบทั้งหมดผ่าน **34 / 34** รายการ

---

## [R0.2] — Security Foundation

### สิ่งที่เพิ่มเข้ามา
- ระบบ Authentication ด้วย `scrypt` + HMAC-SHA256 Bearer Session Token (เก็บในหน่วยความจำเท่านั้น) พร้อม Revocable Logout
- Role-Based Access Control (RBAC): `admin`, `analyst`, `viewer` บังคับตรวจสิทธิ์ฝั่งเซิร์ฟเวอร์ทุก API
- Sliding-Window Rate Limiting แยกตาม Auth / API / AI และ Payload Size Limit (`256KB`)
- Input Validation สำหรับ IP/CIDR/Port/PID/Enums
- SHA-256 Hash-Chained Audit Trail
- AI Prompt Injection Defense (`<untrusted_security_data>`, Output Validation และ Human Approval)
- แถบแจ้งสถานะ `Simulation Mode` อย่างโปร่งใสสำหรับ Firewall WFP และ Windows EDR Response
- ชุดทดสอบอัตโนมัติเริ่มต้น **25 tests** (Unit + API Security Integration)

---

## [R0.1] — Initial Console & Redesign

- สร้าง SentinelX AI Unified Security Console (Command Center, Threat Intel, Firewall, Assets & EDR, AI Analyst, Reports & Plan)
- ปรับโฉม UI เป็นธีม Dark Obsidian Command Center พร้อม Top Navigation Bar
- เชื่อม Gemini AI Triage & Chat ผ่าน Backend API (`@google/genai`)
- แทนที่ข้อมูล mock ฝั่ง Frontend ด้วย State API ฝั่งเซิร์ฟเวอร์ (JSON Persistence)
