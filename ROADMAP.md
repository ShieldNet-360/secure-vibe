# SecureVibe — Roadmap

> **AI-native AppSec** — tự động hoá *sinh code an toàn* và *đảm bảo bảo mật*, dệt thẳng vào vòng lặp dev. AI viết code với tốc độ máy; AppSec thủ công (review định kỳ, pentest hằng quý) không đuổi kịp.

## Định hướng
- **AppSec** — sống trong editor + CI của dev
- Vòng đời: 🛡️ **Prevent** → 🔎 **Assure** → 🔄 **Learn**.
- **Skills = moat.** Scanner tất định giữ *hẹp, chính xác cao* — không đua commodity (Semgrep / Trivy / gitleaks).
- **2 lane rạch ròi:** tất định = *fact* (near-zero FP, agentless) · semantic = *hypothesis* (cần verify).
- Bám **Secure SDLC / DevSecOps**: shift-left → SAST · SCA · DAST → security gate → continuous assurance.
- Mọi thứ đo bằng benchmark. Implement từ từ.

## Nguyên tắc chốt
- **Fix = advice field** trong scan; con người sửa (+ agent-có-skill).
- **VERIFY chỉ cho lỗi semantic exploitable** — fact tất định đã chắc, không cần. *(Ngoại lệ: Actions script-injection, deps = reachability, secrets = liveness.)*
- **Scanner tất định giữ hẹp: `secret` + `dependency`** — nơi code-AI sai đặc trưng (hardcode key, typosquat). **IaC / Docker → skill.**
- **Authoring theo bản chất:** kiến thức → **skill** (*knowledge only*); policy/pattern → **rule file**.
- **External tool** đã nằm trong skill (frontmatter) — mở rộng, không xây lại.
- **Tích hợp ngoài (Jira / CI…)** ở *rìa* qua SARIF/MCP, không nhét connector vào core.

---

## Sản phẩm làm gì
- 🛡️ **Prevent** *(shift-left · secure-by-design · guardrails)* — tiêm skill vào trợ lý code, dạy AI viết an toàn ngay lúc viết.
- 🔎 **Assure** *(SAST + SCA + DAST)* — quét 2 lane (tất định: secret/deps *chắc chắn* · semantic AI+skill: lỗi *logic*) → **khẳng định** lỗ semantic bằng PoC → advice (người sửa).
- 🚧 **Enforce** *(DevSecOps gate · policy-as-code)* — xuất SARIF · gate CI lỗi *mới* · báo trong PR.
- 🧩 **Extend** *(policy-as-code · custom detectors)* — thêm **rule pattern** (policy → file) + **skill** (kiến thức).
- 🔄 **Learn** *(continuous assurance)* — AI báo skill sai → người review + cải thiện → lần sau tốt hơn.

---

## Đo bằng benchmark

**Ý tưởng — replay lỗi lịch sử.** Mỗi *case* = một **commit-fix OSS thật** → cho 2 mốc: code **đang dính lỗi** (`vuln`) và **đã vá** (`fix` = đáp án). Nguồn: OSV / GHSA / CVEfixes, chọn theo scope skill; bù thêm synthetic (DVWA / NodeGoat / OWASP).

**Một case đo được cả 3 lens:**

| Lens | Làm gì trên case | Đo |
|---|---|---|
| 🛡️ **Prevent** | đục hàm, bắt AI viết lại (có / không skill) | **delta** = vuln-rate(không skill) − vuln-rate(có skill) |
| 🔎 **Detect** | scan code `vuln` | **precision-gated recall** (bắt đúng, ít nhiễu) |
| ✅ **Verify** | gen PoC + chạy **vi sai** | **PoC-correct** = fire-trên-`vuln` ∧ silent-trên-`fix` |

**Ground-truth lấy free từ git:** `fix` diff = **oracle** chấm điểm · test sẵn của repo = **cổng chức năng**.

**Kỷ luật:** *blind-run* (agent không biết đáp án) · chấm theo **vuln-class**, không so-khớp-code · khử *contamination* bằng delta + ưu tiên CVE post-cutoff.

**Corpus:** `bench/corpus-tier-a.md` — Tier A **94 case · 59 golden · 19 VERIFY-ready** (7 skill). ~15 skill đo được qua OSS-replay (Tier A + B).

**North-star:** delta/skill · precision-gated recall · PoC-correct-rate.

**Ngưỡng đạt chuẩn** *(target — calibrate sau baseline T1):*

| Lens | Đạt chuẩn |
|---|---|
| 🛡️ Prevent | giảm ≥ **80%** tương đối (safe-rate ≥ **90%**) · CI(delta) > 0 |
| 🔎 Detect — tất định | precision ≥ **99%** · recall ≥ **99%** |
| 🔎 Detect — semantic | precision = recall ≥ **95%** |
| ✅ Verify | PoC-correct ≥ **97%** · false-confirm ≈ 0 |

Skill CI gate: skill mới phải qua bar · skill sửa **không được tụt**.

---

## Lộ trình

### Tháng 1 — Đo được + khẳng định
**🎯 Mục tiêu**
- Bảng **baseline 3-lens** cho **7 skill** Tier A (delta · precision-gated recall · PoC-correct).
- Verify pilot: PoC-correct trên **≥ 19 VERIFY-ready case**.

**🔧 Tính năng**
- **`bench`** — 3-lens harness *(baseline security metrics)*.
- **Finding template + Verify template** — output contract *(SAST finding + DAST evidence · PoC dạng **BDD** Given–When–Then)*.
- **Finding-confirmation** *(flagship · DAST)* — gen PoC → vi sai (fire-vuln / silent-fixed) → verdict → cắt FP.

### Tháng 2 — Đào sâu + lõi tất định
**🎯 Mục tiêu**
- **≥ 15 skill** Tier A có số; giữ skill đạt bar **Prevent giảm ≥ 80%** (safe-rate ≥ 90%).
- Deterministic core (tool, secret + deps): **precision = recall ≥ 99%**.
- Verify: **PoC-correct ≥ 97%**.

**🔧 Tính năng**
- **Skill delta-ranking** — xếp hạng, đào sâu, cắt delta≈0 *(shift-left tuning)*.
- **Deterministic core → secret + deps** *(secrets scanning · SCA · supply-chain)*; IaC/Docker → skill.
- **Signed attestation** *(in-toto / SLSA — bằng chứng exploitability)*.
- **Learn ↔ bench loop** *(continuous assurance)*.
- **`skill doctor`** — freshness + chữ ký.

### Tháng 3 — Mở rộng + siết cổng + công khai
**🎯 Mục tiêu**
- Semantic detect đạt **precision = recall ≥ 95%**.
- **Tier B: +8 skill** (→ ~15 skill đo được qua OSS).
- Benchmark **công khai** — số reproducible, đối chiếu **OWASP / CWE**.

**🔧 Tính năng**
- **Extensible rules** `.secure-vibe/rules/` *(policy-as-code · regex · ReDoS-safe · dry-run)*.
- **Skill-pack loader** (private · signed).
- **baseline/ratchet** + **PR inline comments** *(DevSecOps gate · SARIF → Code Scanning)*.
- **skill CI gate** (sàn delta = *regression gate*).
- **Catalog skill** — scorecard + coverage map.
- **Tier B corpus** + public benchmark.
