# SentinelX AI

**Unified AI Security Platform** — AI-Powered Firewall, EDR & Threat Response Console

ปัจจุบันโปรเจกต์อยู่ที่เวอร์ชัน **R0.2 — Security Foundation** ซึ่งเป็นคอนโซลบริหารจัดการความปลอดภัยองค์กร (Security Management Console) ที่มีฐานความปลอดภัยฝั่งเซิร์ฟเวอร์ครบถ้วน พร้อมแยกขอบเขตอย่างชัดเจนระหว่าง **ส่วนที่ทำงานจริงแล้ว** และ **ส่วนที่ยังเป็นโหมดจำลอง (Simulation Mode)** สำหรับรอเชื่อมต่อ Windows Agent ในเฟสถัดไป

---

## สถานะความสามารถปัจจุบัน (R0.2)

### ส่วนที่ทำงานจริงบนเซิร์ฟเวอร์แล้ว
- **Authentication & Session**: เข้ารหัสรหัสผ่านด้วย `scrypt` (random salt ต่อผู้ใช้), Session Token ลงนามด้วย HMAC-SHA256 และเก็บฝั่ง Client ในหน่วยความจำ (`Authorization: Bearer`) เท่านั้น พร้อมรองรับการยกเลิก Session (Logout) ทันที
- **First-Run Admin Setup Lock**: หากยังไม่กำหนด `ADMIN_BOOTSTRAP_PASSCODE` ระบบจะเปิดหน้าตั้งค่า Admin ครั้งแรกแบบ One-time และล็อกตัวเองทันทีหลังสร้างบัญชีสำเร็จ
- **Role-Based Access Control (RBAC)**: บังคับตรวจสิทธิ์ฝั่งเซิร์ฟเวอร์ทุก Route ด้วย 3 บทบาท (`admin`, `analyst`, `viewer`)
- **Rate Limiting & Input Validation**: จำกัดอัตราคำขอแบบ Sliding Window แยกตามกลุ่ม (Auth, API, AI), จำกัดขนาด Payload (`256KB`), และตรวจสอบ IP/CIDR/Port/PID/Enums ก่อนประมวลผล
- **Tamper-Evident Audit Log**: บันทึกผู้กระทำ, บทบาท, IP, เวลา, ผลลัพธ์ (`success` / `denied`) และเชื่อมโยงด้วย **SHA-256 Hash Chain** ที่ตรวจสอบความสมบูรณ์ได้ผ่าน `GET /api/audit`
- **AI Security Assistant (Backend Gemini API)**: เรียก Gemini API ฝั่งเซิร์ฟเวอร์ผ่าน `@google/genai` (`ai.interactions.create`) โดยแยกข้อมูล Log เป็น `<untrusted_security_data>` เพื่อป้องกัน Prompt Injection, ตรวจสอบรูปแบบ JSON ผลลัพธ์, ระงับกฎ `ALLOW` ที่กว้างเกินไป หรือกรณีพบสัญญาณ Prompt Injection และต้องให้มนุษย์อนุมัติก่อนเพิ่มกฎเสมอ
- **Automated Tests**: มี Unit Tests และ HTTP API Security Integration Tests ครอบคลุม 25 กรณี

### ส่วนที่ยังเป็น Simulation Mode (รอเฟส R0.3–R1.0)
- การบังคับใช้กฎ Firewall บน **Windows Filtering Platform (WFP)**
- การสั่งงาน **Isolate Host** และ **Kill Process** บนเครื่อง Windows จริง (ปัจจุบันเปลี่ยนสถานะใน Policy/State Store และบันทึก Audit Trail)
- การเก็บ Telemetry จริงผ่าน **ETW / Windows Agent (mTLS)**
- ฐานข้อมูลหลักยังใช้ไฟล์ JSON (`data/sentinelx-state.json` และ `data/sentinelx-auth.json`) รอย้ายเป็น **PostgreSQL** ใน R1.0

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
| ดูสถานะระบบ (`/api/state`) & Audit Trail (`/api/audit`) | ได้ | ได้ | ได้ |
| ทดสอบ Firewall Simulator (`/api/firewall/simulate`) | ได้ | ได้ | ได้ |
| สร้าง/แก้ไข/ลบกฎ Firewall & Quick Block | ได้ | ได้ | ปฏิเสธ (403) |
| สั่ง Isolate / Kill Process (Simulation) | ได้ | ได้ | ปฏิเสธ (403) |
| เปลี่ยนสถานะ & เพิ่มบันทึก Incident | ได้ | ได้ | ปฏิเสธ (403) |
| วิเคราะห์ด้วย Gemini AI Triage & Chat | ได้ | ได้ | ปฏิเสธ (403) |
| จัดการบัญชีผู้ใช้ & สิทธิ์ (`/api/auth/users`) | ได้ | ปฏิเสธ (403) | ปฏิเสธ (403) |
| รีเซ็ตข้อมูลตัวอย่าง (`/api/state/reset`) | ได้ | ปฏิเสธ (403) | ปฏิเสธ (403) |

---

## ตัวแปรสภาพแวดล้อม (Environment Variables)

คัดลอกโครงสร้างจาก `.env.example` (ห้าม Commit ไฟล์ `.env` ที่มี Secret จริงขึ้น Repository):

| ตัวแปร | จำเป็นหรือไม่ | คำอธิบาย |
| :--- | :---: | :--- |
| `GEMINI_API_KEY` | จำเป็นสำหรับฟีเจอร์ AI | API Key ของ Gemini สำหรับใช้งานฝั่งเซิร์ฟเวอร์เท่านั้น |
| `APP_URL` | แนะนำ | URL หลักของแอปพลิเคชัน |
| `ADMIN_BOOTSTRAP_PASSCODE` | ตัวเลือก | Passcode สำหรับบัญชี `admin` หากเว้นว่าง แอปจะแสดงหน้า First-Run Admin Setup ครั้งแรกและล็อกทันทีเมื่อตั้งค่าเสร็จ |

> ในสภาพแวดล้อม AI Studio ให้กำหนด Secret ผ่านแผง **Settings > Secrets**

---

## การติดตั้งและใช้งาน

```bash
# 1. ติดตั้ง Dependencies
npm install

# 2. รันโหมดพัฒนา (Express + Vite Middleware บนพอร์ต 3000)
npm run dev

# 3. ตรวจสอบ TypeScript
npm run lint

# 4. รัน Unit Tests และ API Security Integration Tests (25 tests)
npm test

# 5. Build สำหรับ Production
npm run build
npm run start
```

---

## API Endpoints หลัก

| Method | Path | สิทธิ์ที่ต้องใช้ | รายละเอียด |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Public | ตรวจสถานะเซิร์ฟเวอร์และเวอร์ชัน Release |
| `GET` | `/api/auth/status` | Public | ตรวจสถานะการตั้งค่าเริ่มต้นและ Session ปัจจุบัน |
| `POST` | `/api/auth/setup` | Public (One-time) | ตั้งค่าบัญชี Admin ครั้งแรก (Rate Limited, ล็อกหลังสร้างสำเร็จ) |
| `POST` | `/api/auth/login` | Public | เข้าสู่ระบบเพื่อรับ Bearer Token (Rate Limited) |
| `POST` | `/api/auth/logout` | Authenticated | ยกเลิก Session Token ทันที |
| `GET` / `POST` / `PATCH` | `/api/auth/users` | `users:manage` (`admin`) | ดูรายชื่อ สร้าง และปรับสิทธิ์/ปิดใช้งานบัญชี |
| `GET` | `/api/audit` | `audit:read` | ดึง Audit Log พร้อมผลตรวจสอบความสมบูรณ์ SHA-256 Hash Chain |
| `GET` | `/api/state` | `state:read` | ดึงข้อมูลสถานะทั้งหมดของระบบ |
| `POST` | `/api/state/reset` | `state:reset` (`admin`) | คืนค่าข้อมูลตัวอย่างเริ่มต้น |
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
├── src/
│   ├── App.tsx                    # App shell, AuthGate, RBAC state และเมนูนำทาง
│   ├── types/security.ts          # TypeScript types กลางของระบบ
│   ├── data/seedData.ts           # ชุดข้อมูลตัวอย่างเริ่มต้น
│   ├── server/
│   │   ├── createApp.ts           # Express app factory (Auth, RBAC, Rate Limit, Audit)
│   │   ├── authStore.ts           # จัดการผู้ใช้ scrypt และ revocable sessions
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
2. **R0.3 – Windows Agent**: Agent Registration, Device Identity, mTLS และ Heartbeat
3. **R0.4 – Real Firewall**: เชื่อม Windows Filtering Platform (WFP) เพื่อบังคับใช้กฎกับ Network จริง
4. **R0.5 – Real EDR**: เก็บ ETW Telemetry และ Process Monitoring จริงบน Endpoint
5. **R0.6 – Response**: Isolate, Kill Process และ File Quarantine บนเครื่องจริง
6. **R0.7 – AI SOC**: Automated Threat Correlation และ Playbook Recommendations
7. **R1.0 – Enterprise Release**: PostgreSQL, Message Broker, HA, Monitoring และ Compliance Validation
