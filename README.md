# SentinelX AI

**Unified AI Security Platform** — AI-Powered Firewall, EDR & Threat Response Console

ปัจจุบันโปรเจกต์อยู่ที่เวอร์ชัน **R0.2.1 — Security Hardening** ซึ่งเป็นคอนโซลบริหารจัดการความปลอดภัยองค์กร (Security Management Console) ที่ปิดประเด็นความมั่นคงปลอดภัยระดับ P0/P1/P2 จากการทบทวนรอบ R0.2 ก่อนเข้าสู่เฟส **R0.3 (Windows Agent)** พร้อมแยกขอบเขตอย่างชัดเจนระหว่าง **ส่วนที่ทำงานจริงบนเซิร์ฟเวอร์แล้ว** และ **ส่วนที่ยังเป็นโหมดจำลอง (Simulation Mode)**

---

## สถานะความสามารถปัจจุบัน (R0.2.1)

### ส่วนที่ทำงานจริงบนเซิร์ฟเวอร์แล้ว
- **Authentication & Production Setup Lock**: เข้ารหัสรหัสผ่านด้วย `scrypt` (random salt ต่อผู้ใช้) และล็อกหน้า First-Run Admin Setup อัตโนมัติในโหมด **Production** (`403 Forbidden` และหยุดการบูตหากยังไม่มี `ADMIN_BOOTSTRAP_PASSCODE` หรือบัญชี Admin) ส่วนโหมด Dev/Preview ยังเปิดให้ตั้งค่าครั้งแรกแบบ One-time และล็อกตัวเองทันทีหลังสร้างบัญชีสำเร็จ
- **Stable Session Secret Enforcement**: ลงนาม Session Token ด้วย HMAC-SHA256 และเก็บฝั่ง Client ในหน่วยความจำ (`Authorization: Bearer`) เท่านั้น ในโหมด Production บังคับกำหนด `SESSION_SECRET` (≥ 32 ตัวอักษร) แบบ Fail-Closed ส่วน Dev/Preview ใช้ค่าสุ่มในหน่วยความจำเมื่อไม่ได้กำหนด (ไม่ใส่ `SESSION_SECRET` ไว้ใน `.env.example`)
- **Trusted Proxy / Client IP Hardening**: เลิกเชื่อถือ Header `X-Forwarded-For` ที่ส่งมาจากภายนอกโดยตรง เปลี่ยนมาใช้ `req.ip` ของ Express ร่วมกับค่า `TRUST_PROXY` (ค่าเริ่มต้น `false` ป้องกันการปลอม IP เพื่อหลบเลี่ยง Rate Limit)
- **Role-Based Access Control (RBAC)**: บังคับตรวจสิทธิ์ฝั่งเซิร์ฟเวอร์ทุก Route ด้วย 3 บทบาท (`admin`, `analyst`, `viewer`)
- **Rate Limiting & Input Validation**: จำกัดอัตราคำขอแบบ Sliding Window แยกตามกลุ่ม (Auth, API, AI), จำกัดขนาด Payload (`256KB`), และตรวจสอบ IP/CIDR/Port/PID/Enums ก่อนประมวลผล
- **Append-Only Audit Ledger & Checkpoint Anchor**: เปลี่ยนจากการเก็บ Audit แบบจำกัดจำนวนใน state เป็นไฟล์ **Append-Only NDJSON** (`data/sentinelx-audit.ndjson`) ที่มีลำดับ `seq` แบบเพิ่มต่อเนื่องและเชื่อมโยงด้วย **SHA-256 Hash Chain** แยกไฟล์ **Checkpoint Anchor** (`data/sentinelx-audit-checkpoint.json`) เพื่อตรวจจับการแก้ไขหรือตัดทอนท้ายไฟล์ พร้อมตัวเลือกส่ง Checkpoint ไปยัง Webhook ภายนอก (`AUDIT_CHECKPOINT_WEBHOOK_URL`) แบบ HTTPS เท่านั้น (บล็อก Private/Loopback/Metadata hosts) และการรีเซ็ตข้อมูลตัวอย่าง (`POST /api/state/reset`) จะ **ไม่ลบ** ประวัติ Audit Ledger
- **AI Security Assistant (Backend Gemini API)**: เรียก Gemini API ฝั่งเซิร์ฟเวอร์ผ่าน `@google/genai` (`ai.interactions.create`) โดยแยกข้อมูล Log เป็น `<untrusted_security_data>` เพื่อป้องกัน Prompt Injection, ตรวจสอบรูปแบบ JSON ผลลัพธ์, ระงับกฎ `ALLOW` ที่กว้างเกินไป หรือกรณีพบสัญญาณ Prompt Injection และต้องให้มนุษย์อนุมัติก่อนเพิ่มกฎเสมอ
- **Automated Tests**: มี Unit Tests และ HTTP API Security Integration Tests ครอบคลุม **34 กรณี** (ผ่าน 100%)

### ส่วนที่ยังเป็น Simulation Mode (รอเฟส R0.3–R1.0)
- การบังคับใช้กฎ Firewall บน **Windows Filtering Platform (WFP)**
- การสั่งงาน **Isolate Host** และ **Kill Process** บนเครื่อง Windows จริง (ปัจจุบันเปลี่ยนสถานะใน Policy/State Store และบันทึก Audit Ledger)
- การเก็บ Telemetry จริงผ่าน **ETW / Windows Agent (mTLS)**
- ฐานข้อมูลหลักยังใช้ไฟล์ JSON (`data/sentinelx-state.json` และ `data/sentinelx-auth.json`) รอย้ายเป็น **PostgreSQL** ใน R1.0 (ส่วน Audit Ledger แยกเป็น `data/sentinelx-audit.ndjson` + `data/sentinelx-audit-checkpoint.json`)

---

## โมดูลหลักในระบบ

| โมดูล | ความสามารถ |
| :--- | :--- |
| **Command Center** | ภาพรวม Threat Level, Incidents, Endpoint Status, System Integrity Gauge, กราฟ Predictive Threat Modeling, แผนผัง Live Topography และ Audit Trail |
| **Threat Intel (Incidents)** | คิวเหตุการณ์ภัยคุกคาม, หลักฐาน Log ที่เชื่อมโยง Firewall + EDR, MITRE ATT&CK Reference, เปลี่ยนสถานะ, บันทึก Analyst Note, Quick Block IP / Isolate (Sim) |
| **Firewall** | จัดการกฎ Inbound/Outbound, CIDR & Port Matching, Priority Reorder (First-Match Wins), Enable/Disable, Traffic Simulator และ Traffic Logs |
| **Assets & EDR** | รายการ Endpoint (Windows/Linux/macOS), ตรวจสอบ Processes / Connections / Persistence, Isolate / Kill Process (Sim) และ Block IP จากการเชื่อมต่อ |
| **AI Analyst** | วิเคราะห์ Incident หรือ Raw Log อัตโนมัติ (Structured JSON Triage + Prompt Guard) และแชทกับ SOC AI Assistant ที่อ้างอิงสถานะระบบล่าสุด |
| **Reports & Plan** | Phase 0 Architecture & Roadmap Configurator สำหรับเลือกขอบเขต ระบบปฏิบัติการ และแผนพัฒนา |

---

## สิทธิ์การใช้งาน (RBAC Matrix)

| ความสามารถ | `admin` | `analyst` | `viewer` |
| :--- | :---: | :---: | :---: |
| ดูสถานะระบบ (`/api/state`) & Audit Integrity (`/api/audit`) | ได้ | ได้ | ได้ |
| ทดสอบ Firewall Simulator (`/api/firewall/simulate`) | ได้ | ได้ | ได้ |
| สร้าง/แก้ไข/ลบกฎ Firewall & Quick Block | ได้ | ได้ | ปฏิเสธ (403) |
| สั่ง Isolate / Kill Process (Simulation) | ได้ | ได้ | ปฏิเสธ (403) |
| เปลี่ยนสถานะ & เพิ่มบันทึก Incident | ได้ | ได้ | ปฏิเสธ (403) |
| วิเคราะห์ด้วย Gemini AI Triage & Chat | ได้ | ได้ | ปฏิเสธ (403) |
| จัดการบัญชีผู้ใช้ & สิทธิ์ (`/api/auth/users`) | ได้ | ปฏิเสธ (403) | ปฏิเสธ (403) |
| รีเซ็ตข้อมูลตัวอย่าง (`/api/state/reset`) | ได้ | ปฏิเสธ (403) | ปฏิเสธ (403) |

---

## ตัวแปรสภาพแวดล้อม (Environment Variables)

โครงสร้างตัวแปรทั่วไปอยู่ใน `.env.example` (ห้าม Commit ไฟล์ `.env` ที่มี Secret จริงขึ้น Repository):

| ตัวแปร | จำเป็นหรือไม่ | คำอธิบาย |
| :--- | :---: | :--- |
| `GEMINI_API_KEY` | จำเป็นสำหรับฟีเจอร์ AI | API Key ของ Gemini สำหรับใช้งานฝั่งเซิร์ฟเวอร์เท่านั้น |
| `APP_URL` | แนะนำ | URL หลักของแอปพลิเคชัน |
| `ADMIN_BOOTSTRAP_PASSCODE` | **จำเป็นใน Production** | Passcode สำหรับบัญชี `admin` ระบบจะปฏิเสธการบูตและปิด First-Run Setup (`403`) ในโหมด Production หากไม่มีค่านี้และยังไม่มีบัญชี Admin |
| `SESSION_SECRET` | **จำเป็นใน Production** | กุญแจลงนาม Session Token (อย่างน้อย 32 ตัวอักษร) โหมด Dev/Preview ใช้ค่าสุ่มในหน่วยความจำหากเว้นว่าง (ไม่ระบุใน `.env.example`) |
| `TRUST_PROXY` | ตัวเลือก (ค่าเริ่มต้น `false`) | ตั้งค่า Express `trust proxy` เฉพาะเมื่อรันหลัง Reverse Proxy ที่เชื่อถือได้ (เช่น `1` หรือ `loopback`) เพื่ออ่าน Client IP อย่างปลอดภัย |
| `AUDIT_CHECKPOINT_WEBHOOK_URL` | ตัวเลือก | URL ปลายทางแบบ `https://` สำหรับส่ง Audit Checkpoint Anchor ออกนอกเครื่อง (บล็อก Private/Loopback/Metadata hosts อัตโนมัติ) |

> ในสภาพแวดล้อม AI Studio ให้กำหนด Secret ผ่านแผง **Settings > Secrets**

---

## การติดตั้งและใช้งาน (Dependency Reproducibility)

ในสภาพแวดล้อม Workspace หลักมีไฟล์ **`bun.lock`** สำหรับล็อกเวอร์ชัน Dependencies ให้คงที่ (หากดาวน์โหลดเป็น ZIP หรือ Sync ออกแล้วระบบ Export ไม่รวมไฟล์ lockfile ให้รัน `bun install` หรือ `npm install` เพื่อสร้าง lockfile ใหม่และ Commit เก็บไว้ใน Repository ของคุณ):

```bash
# 1. ติดตั้ง Dependencies แบบยึดตาม Lockfile (แนะนำเมื่อมี bun.lock)
bun install --frozen-lockfile
# หรือกรณีใช้ npm (และ commit package-lock.json ที่สร้างขึ้น)
npm install

# 2. รันโหมดพัฒนา (Express + Vite Middleware บนพอร์ต 3000)
npm run dev

# 3. ตรวจสอบ TypeScript
npm run lint

# 4. รัน Unit Tests และ API Security Integration Tests (34 tests)
npm test

# 5. Build สำหรับ Production
npm run build
npm run start
```

---

## API Endpoints หลัก

| Method | Path | สิทธิ์ที่ต้องใช้ | รายละเอียด |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Public | ตรวจสถานะเซิร์ฟเวอร์, `release`, `sessionMode`, `trustProxyEnabled`, `auditAnchorConfigured` |
| `GET` | `/api/auth/status` | Public | ตรวจสถานะการตั้งค่าเริ่มต้น, `productionSetupLocked` และ Session ปัจจุบัน |
| `POST` | `/api/auth/setup` | Public (Dev/Preview One-time) | ตั้งค่าบัญชี Admin ครั้งแรก (ปิดอัตโนมัติ `403` ใน Production หากไม่มี Bootstrap Secret) |
| `POST` | `/api/auth/login` | Public | เข้าสู่ระบบเพื่อรับ Bearer Token (Rate Limited ด้วย Trusted Proxy `req.ip`) |
| `POST` | `/api/auth/logout` | Authenticated | ยกเลิก Session Token ทันที |
| `GET` / `POST` / `PATCH` | `/api/auth/users` | `users:manage` (`admin`) | ดูรายชื่อ สร้าง และปรับสิทธิ์/ปิดใช้งานบัญชี |
| `GET` | `/api/audit` | `audit:read` | ดึง Audit Ledger พร้อมผลตรวจสอบทั้งไฟล์ `totalEntries`, `chainValid`, `checkpointMatched` |
| `GET` | `/api/state` | `state:read` | ดึงข้อมูลสถานะทั้งหมดของระบบ |
| `POST` | `/api/state/reset` | `state:reset` (`admin`) | คืนค่าข้อมูลตัวอย่างเริ่มต้น (โดย **ไม่ลบ** ประวัติ Append-Only Audit Ledger) |
| `POST` / `PATCH` / `DELETE` | `/api/firewall/rules` | `firewall:write` | จัดการกฎ Firewall |
| `POST` | `/api/firewall/rules/:id/move` | `firewall:write` | สลับลำดับ Priority ของกฎ |
| `POST` | `/api/firewall/simulate` | `firewall:simulate` | ทดสอบทราฟฟิกกับ Policy Engine |
| `POST` | `/api/firewall/quick-block` | `firewall:write` | บล็อก IP ต้องสงสัยจาก EDR/Incident |
| `POST` | `/api/endpoints/:id/isolate` | `edr:respond` | สั่ง Isolate / ปลด Isolate เครื่อง (Simulation) |
| `POST` | `/api/endpoints/:id/processes/:pid/kill` | `edr:respond` | ยุติโปรเซส (Simulation) |
| `PATCH` | `/api/incidents/:id` | `incident:write` | เปลี่ยนสถานะหรือเพิ่ม Analyst Note |
| `POST` | `/api/ai/triage` | `ai:analyze` | วิเคราะห์ Incident/Log ด้วย Gemini AI (Prompt Guard + AI Rate Limit) |
| `POST` | `/api/ai/chat` | `ai:analyze` | สนทนากับ SOC Analyst AI (Prompt Guard + AI Rate Limit) |

---

## โครงสร้างโปรเจกต์

```text
├── server.ts                      # Entry point ของเซิร์ฟเวอร์ Express + Vite
├── CHANGELOG.md                   # บันทึกการเปลี่ยนแปลงและ Acceptance Criteria (R0.1–R0.2.1)
├── bun.lock                       # Lockfile สำหรับล็อกเวอร์ชัน Dependencies
├── src/
│   ├── App.tsx                    # App shell, AuthGate, RBAC state และเมนูนำทาง
│   ├── types/security.ts          # TypeScript types กลางของระบบ
│   ├── fixtures/seedData.ts       # ชุดข้อมูลตัวอย่างเริ่มต้น (แยกจาก data/ เพื่อไม่ชน .gitignore/export)
│   ├── server/
│   │   ├── createApp.ts           # Express app factory (Auth, RBAC, Trusted Proxy, Audit)
│   │   ├── authStore.ts           # จัดการผู้ใช้ scrypt, revocable sessions และ Production lock
│   │   ├── auditLedger.ts         # Append-only NDJSON audit ledger & checkpoint anchor
│   │   ├── auditLedger.test.ts    # Unit tests ด้านความสมบูรณ์ของ Audit Ledger และ URL anchor
│   │   ├── securityGuard.ts       # RBAC matrix, HMAC token, Rate limiter, Hash-chained audit
│   │   ├── securityGuard.test.ts  # Unit tests ด้านความปลอดภัยฝั่งเซิร์ฟเวอร์
│   │   └── geminiClient.ts        # เรียก Gemini API ฝั่งเซิร์ฟเวอร์พร้อม Prompt Guard
│   ├── utils/
│   │   ├── apiClient.ts           # Fetch wrapper เก็บ Bearer token ในหน่วยความจำ
│   │   ├── firewallEngine.ts      # Policy validation & first-match evaluation engine
│   │   ├── promptDefense.ts       # คัดกรอง Prompt Injection & ตรวจสอบผลลัพธ์ AI
│   │   ├── securityMetrics.ts     # คำนวณ KPI, Integrity Score และ Global Threat Level
│   │   ├── architectureConfig.ts  # Logic ของหน้า Phase 0 Architecture Configurator
│   │   └── *.test.ts              # Unit tests สำหรับ pure logic
│   └── components/                # UI Components ของทุกโมดูล + AuthGate + SecurityAccessModal
└── tests/
    └── apiSecurity.test.ts        # HTTP API Integration & Security Test Suite
```

---

## แผนการพัฒนา (Release Roadmap)

1. **R0.2 – Security Foundation (เสร็จแล้ว)**: Auth, RBAC, Rate Limiting, Input Validation, Prompt Injection Defense, Hash-Chained Audit Log และ Automated Tests
2. **R0.2.1 – Security Hardening (เสร็จแล้ว)**: Production Setup Lock, Stable `SESSION_SECRET` Fail-Closed Check, Trusted Proxy (`TRUST_PROXY`), Append-Only NDJSON Audit Ledger + Checkpoint Anchor และ 34 Automated Tests
3. **R0.3 – Windows Agent**: Agent Registration, Device Identity, mTLS และ Heartbeat
4. **R0.4 – Real Firewall**: เชื่อม Windows Filtering Platform (WFP) เพื่อบังคับใช้กฎกับ Network จริง
5. **R0.5 – Real EDR**: เก็บ ETW Telemetry และ Process Monitoring จริงบน Endpoint
6. **R0.6 – Response**: Isolate, Kill Process และ File Quarantine บนเครื่องจริง
7. **R0.7 – AI SOC**: Automated Threat Correlation และ Playbook Recommendations
8. **R1.0 – Enterprise Release**: PostgreSQL, Message Broker, HA, Monitoring และ Compliance Validation
