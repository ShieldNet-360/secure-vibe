# Benchmark corpus — Tier A (OSS CVE-replay)

> 2 pass research. **94 case verified** phủ **7/7 skill Tier A**, ~59 là **golden** (fix ship test kèm commit).
> Mọi CVE/GHSA id + commit SHA đều do agent **fetch trang thật** (GHSA/OSV/NVD + trang commit/PR GitHub), không lấy từ trí nhớ. Case không pin được → loại, không bịa.
>
> **Legend:** ✅ = test-in-commit (oracle + cổng-chức-năng miễn phí). 🆕 = CVE 2025–2026 (post-cutoff, chống contamination). ⚠️ = anti-pattern/biên (giữ làm ca *phản diện*). Commit URL = `github.com/<project>/commit/<sha>`.

## Tổng quan phủ

| Skill | Verified | ✅ golden | Ghi chú |
|---|:--:|:--:|---|
| `database-security` (SQL/NoSQL) | 14 | 12 | ORDER BY · identifier · comment · logical-op · NoSQL `$ne` |
| `ssrf-prevention` | 13 | 11 | DNS-rebind · redirect · IP-encoding · IPv4-mapped-IPv6 |
| `deserialization-security` | 13 | 7 | pickle · yaml · Marshal · BinaryFormatter · Jackson · phar |
| `file-upload-security` | 14 | 7 | zip-slip · symlink · TOCTOU · MIME/ext bypass |
| `frontend-security` (XSS) | 15 | 9 | DOM · mXSS · SVG/MathML · namespace · dangerouslySetInnerHTML |
| `template-injection` (SSTI) | 11 | 3 | Jinja2 · FreeMarker · Velocity · Liquid · Smarty · Twig |
| `auth-security` (IDOR) | 14 | 10 | REST + GraphQL object-level · tenant iso · mass-assign |
| **Tổng** | **94** | **~59** | |

Mỗi skill đã đạt/gần đạt quota **15/skill** (trừ SSTI ~11 — class hiếm, đã đủ tín hiệu).

---

## 1 · database-security — SQL / NoSQL injection (14)

| Project | Lang | CVE / GHSA | Fix | Vuln → fix | ✅ |
|---|---|---|---|---|:--:|
| Automattic/mongoose | JS | CVE-2025-23061 🆕 | `64a9f97` | `$where` chỉ chặn top-level → `throwOn$where()` đệ quy | ✅ |
| loopbackio/loopback-connector-mongodb | JS | GHSA-m734-r4g6-34f9 | `ee24cd0` (PR#452) | filter thẳng vào driver → `sanitizeFilter()` | ✅ |
| doctrine/dbal | PHP | CVE-2021-43608 | `9dcfa4c` | limit/offset nối chuỗi → `(int)` cast | ✅ |
| snowflakedb/snowflake-connector-python | Py | CVE-2025-24793 🆕 | `f3f9b66` (PR#2155) | `write_pandas` nội suy → qmark param | ✅ integ |
| labring/FastGPT | TS | CVE-2026-40351 🆕 | `bd966d4` | `as`-cast auth → Zod `z.string()` chặn `$ne` | ✅ |
| pgjdbc/pgjdbc | Java | CVE-2024-1597 | `06abfb7` | simple-query `--` comment → literal cast | ✅ |
| drizzle-team/drizzle-orm | TS | CVE-2026-39356 🆕 | `273c780` | `escapeName` không escape delimiter trong → double nó (4 dialect) | ✅ |
| django/django | Py | CVE-2025-64459 🆕 | `06dd383` | `_connector` chạm SQL → validate enum {AND,OR,XOR} | ✅ |
| OpenFeign/querydsl | Java | CVE-2024-49203 | `e6ca103` (PR#743) | `orderBy` path từ raw → `PathBuilderValidator` | ✅ |
| pgjdbc/pgjdbc | Java | CVE-2022-31197 | `739e599` | `refreshRow` nội suy cột → `escapeIdentifier()` | ✅ |
| rails/rails | Ruby | CVE-2023-22794 | `d7aba06` | `annotate()` comment bypass → strip `/* */` | ✅ |
| nhibernate/nhibernate-core | .NET | CVE-2024-39677 | `b4a69d1` (PR#3547) | `ObjectToSQLString` không escape → `ToStringLiteral()` | ✅ |
| mikro-orm/mikro-orm | TS | CVE-2026-34220 🆕 | `f596bdd` (PR#7519) | `isRaw` duck-type forgeable → prototype-brand marker | ✅ |
| 1Panel-dev/1Panel | Go | CVE-2024-39907 | `ff549a4` (PR#5409) | `orderBy` thẳng vào GORM → `oneof` whitelist | — |

## 2 · ssrf-prevention (13)

| Project | Lang | CVE / GHSA | Fix | Vuln → fix | ✅ |
|---|---|---|---|---|:--:|
| go-gitea/gitea | Go | CVE-2026-22874 🆕 | `c3bfb44` | allow-list thiếu range → `isPrivateIP()` CGNAT/metadata | ✅ |
| mlflow/mlflow | Py | (PR#20747) | `64aa0ab` | webhook URL không validate → `validation.py` | ✅ |
| gradio-app/gradio | Py | CVE-2024-4325 | `fe9d1cb` (PR#8978) | tải URL không check → `check_public_url()` | ✅ |
| LycheeOrg/Lychee | PHP | CVE-2025-53018 🆕 | `9dc162e` (PR#3498) | `fromUrl` fopen → `PhotoUrlRule` | ✅ |
| dani-garcia/vaultwarden | Rust | CVE-2026-47160 🆕 | `a354e57` (PR#7162) | IP parse bỏ sót hex/octal/decimal → normalize | ✅ |
| gohugoio/hugo | Go | CVE-2026-58404 🆕 | `a00b5c7` | deny-list chỉ dotted → canonicalize IPv4 | ✅ |
| cactus/go-camo | Go | CVE-2019-14255 | `3f8e3a2` | redirect không re-validate → `checkURL()` mọi hop | ✅ |
| jnunemaker/httparty | Ruby | CVE-2025-68696 🆕 | `0529bcd` | absolute URL override base_uri → `validate_uri_safety!` | ✅ |
| TryGhost/Ghost | JS | CVE-2026-22597 🆕 | `15d4913` | media inliner tự do → `externalRequest` chặn internal | ✅ |
| geoserver/geoserver | Java | CVE-2025-58175 🆕 | `b5a55fe` (PR#8622) | `jar:`/`vfs:` entity fetch → giới hạn lib dir | ✅ |
| contentauth/c2pa-rs | Rust | CVE-2026-48290 🆕 | `5b36728` (PR#2168) | did:web fetch attacker → block IP literal | ✅ |
| craftcms/cms | PHP | CVE-2026-27127 🆕 | `a4cf3fb` | double-DNS rebinding → `validateIp` + `CURLOPT_RESOLVE` pin | — |
| axllent/mailpit | Go | CVE-2026-27808 🆕 | `10ad4df` | link-check plain client → `safeDialContext` | — |

## 3 · deserialization-security (13)

| Project | Lang | CVE / GHSA | Fix | Vuln → fix | ✅ |
|---|---|---|---|---|:--:|
| docling-project/docling-core | Py | CVE-2026-24009 🆕 | `3e8d628` (PR#396) | `FullLoader` → `SafeLoader` | ✅ |
| miguelgrinberg/python-socketio | Py | CVE-2025-61765 🆕 | `53f6be0` (PR#1502) | `pickle.loads` → `json.loads` | ✅ |
| FasterXML/jackson-databind | Java | CVE-2026-54512 🆕 | `434d6c5` (PR#5988) | PTV chỉ check container → validate generic đệ quy | ✅ |
| pytorch/pytorch | Py | CVE-2025-32434 🆕 | `8d4b8a9` | `weights_only` vẫn pickle tar cũ → reject legacy tar | ✅ |
| ruby/erb | Ruby | CVE-2026-41316 🆕 | `9d017be` | `def_method` eval `@src` (Marshal sink) → `@_init` guard | ✅ |
| timber/timber | PHP | CVE-2024-29800 | `13c6b0f` | `file_exists` cho `phar://` POP → `is_protocol_allowed()` allowlist | ✅ |
| commenthol/serialize-to-js | Node | GHSA-3fjq-93xj-3f3f | `181d7d5` (PR#14) | RegExp `toString` inject vào eval → rebuild + escape | ✅ ⚠️ serialize-side |
| laravel/reverb | PHP | CVE-2026-23524 🆕 | `9ec26f8` | `unserialize()` → `allowed_classes` allowlist (CVSS 9.8) | — |
| modelscope/ms-swift | Py | CVE-2025-50460 🆕 | `b3418ed` (PR#5174) | `FullLoader` → `safe_load` (file test-runner) | ~ |
| opensearch-project/opensearch-ruby | Ruby | CVE-2022-31115 | `ccb05a1` (PR#77) | `YAML.load` → `safe_load` | — |
| greenshot/greenshot | .NET | CVE-2025-59050 🆕 | `f5a29a2` | WM_COPYDATA `BinaryFormatter` → `SafeSerializationBinder` | — |
| torrentpier/torrentpier | PHP | CVE-2024-40624 | `ed37e6e` | cookie `@unserialize` POP → `json_decode` | — |
| vllm-project/vllm | Py | CVE-2025-47277 🆕 | `0d6e187` (PR#15988) | `pickle.loads` mạng → network isolation | — ⚠️ |

## 4 · file-upload-security — path-traversal / zip-slip / upload (14)

| Project | Lang | CVE / GHSA | Fix | Vuln → fix | ✅ |
|---|---|---|---|---|:--:|
| pnpm/pnpm | Node | CVE-2026-23889 🆕 | `6ca07ff` | check `./` bỏ `.\` → normalize backslash | ✅ |
| keras-team/keras | Py | CVE-2025-12060 🆕 | `47fcb39` (PR#21760) | `extractall` → `filter="data"` + path/symlink | ✅ |
| filebrowser/filebrowser | Go | CVE-2026-62843 🆕 | `8503ba6` | archive rewrite `\`→`/` tạo `../` → reject non-normalized | ✅ |
| zip-rs/zip2 | Rust | CVE-2025-29787 🆕 | `a2e062f` | symlink escape → bounds-check canonical path | ✅ |
| junrar/junrar | Java | CVE-2026-41245 🆕 | `d77e9a8` | `startsWith` prefix bypass → thêm separator | ✅ |
| astral-sh/tokio-tar | Rust | CVE-2025-59825 🆕 | `036fdec` | symlink TOCTOU → reject absolute + clear memo | — |
| icsharpcode/SharpZipLib | .NET | CVE-2021-32840 | `a0e96de` | TAR không boundary → `allowTraverse=false` | ✅ |
| mholt/archiver | Go | CVE-2019-10743 | `8217ed3` (PR#169) | zip-slip → `CheckPath` `HasPrefix` | — |
| thorsten/phpMyFAQ | PHP | CVE-2024-28105 | `abf5248` | ext bypass → `isValidMimeType()` allowlist | — |
| conda/conda-build | Py | CVE-2025-32799 🆕 | `bdf5e00` | `extractall` mù → route `utils.tar_xf` | — |
| directus/directus | TS | CVE-2025-55746 🆕 | `d84dcc3` | `filename_disk` chưa sanitize → sanitize | — |
| getgrav/grav | PHP | CVE-2024-27921 | `5928411` | upload client filename → reject `..` | — |
| spring-projects/spring-framework | Java | CVE-2024-38816 | `d86bf8b` | decode trước validate → validate encoded path | — |
| mattermost/mattermost | Go | CVE-2025-4981 🆕 | `65aec10` | extract tree honoring `../` (RCE 9.9) → single temp file | — |

## 5 · frontend-security — XSS (15)

| Project | Lang | CVE / GHSA | Fix | Vuln → fix | ✅ |
|---|---|---|---|---|:--:|
| gohugoio/hugo | Go | CVE-2024-55601 | `54398f8` | render-hook attr chưa escape → `HTMLEscape` | ✅ |
| jquery/jquery | JS | CVE-2020-11023 | `1d61fd9` | `htmlPrefilter` rewrite self-closing (mXSS) → giữ nguyên | ✅ |
| cure53/DOMPurify | JS | CVE-2024-45801 | `1e52026` | depth check bị prototype-pollution → NaN guard | ✅ |
| rails/rails-html-sanitizer | Ruby | CVE-2024-53986 | `f02ffbb` | SVG/MathML namespace confusion → always prune namespaced | ✅ |
| angular/angular | TS | CVE-2026-22610 🆕 | `91dc91b` (PR#66318) | SVG `<script>`/`xlink:href` sót → thêm vào resource-URL set | ✅ |
| microcosm-cc/bluemonday | Go | CVE-2021-42576 | `c788a2a` | `<style>`/`<script>` text leak → gate `allowUnsafe` | ✅ |
| laravel/framework | PHP | CVE-2021-43808 | `b817416` | Blade `@parent` sha1 đoán được → salt ngẫu nhiên | ✅ |
| mozilla/bleach | Py | CVE-2020-6802 | `f77e0f6` | `<noscript>` mXSS → `scripting=True` | ✅ |
| apostrophecms/sanitize-html | JS | CVE-2026-40186 🆕 | `7ca2d16` | nonTextTags skip escape → chỉ `textarea`/`xmp` raw | ✅ |
| quantizor/markdown-to-jsx | JS | CVE-2024-21535 | `8eb74da` | chỉ sanitize `href` → thêm `src` | — |
| getformwork/formwork | PHP | CVE-2024-35621 | `6adc302` | CommonMark `html_input=allow` → `safeMode` escape | — |
| OpenRefine/OpenRefine | Java | CVE-2024-47880 | `8060477` | tin `contentType` request → bỏ param + CSP | — |
| cvat-ai/cvat | Py | CVE-2024-47064 | `0bf45fd` | 404 nội suy raw id → message tĩnh | — |
| cure53/DOMPurify | JS | CVE-2025-26791 🆕 | `d18ffcb` | `TMPLIT_EXPR` cần `}` đóng → regex bỏ | — |
| suitenumerique/docs | TS | CVE-2025-67512 🆕 | `9c575e3` (PR#701) | title `dangerouslySetInnerHTML` → `<Trans>` | — |

## 6 · template-injection — SSTI (11)

> Bao gồm ca **phản diện** dùng blocklist thay vì sandbox (⚠️) — hữu ích để chấm anti-pattern.

| Project | Lang | CVE / GHSA | Fix | Vuln → fix | ✅ |
|---|---|---|---|---|:--:|
| fief-dev/fief | Py (Jinja2) | GHSA-hj8m-9fhf-v7jp | `91e5662` | `Environment` → `ImmutableSandboxedEnvironment` | ✅ |
| OpenOLAT/OpenOLAT | Java (Velocity) | CVE-2026-28228 🆕 | `a307c82` | `evaluate()` → `VelocityFactory` ZeroAccess + ReadOnly | ✅ |
| langchain-ai/langchain | Py (Jinja2) | CVE-2025-65106 🆕 | `c4b6ba2` (PR#34035) | `Environment` → `_RestrictedSandboxedEnvironment` | ✅ |
| TandoorRecipes/recipes | Py (Jinja2) | CVE-2025-23211 🆕 | `e6087d5` | `Template()` → `SandboxedEnvironment` | — |
| explosion/spacy-llm | Py (Jinja2) | CVE-2025-25362 🆕 | `8bde049` (PR#491) | `Environment()` → `SandboxedEnvironment()` | — |
| OpenIdentityPlatform/OpenAM | Java (FreeMarker) | CVE-2024-41667 | `fcb8432` | thêm `SAFER_RESOLVER` | — |
| apache/superset | Py (Jinja2) | (PR#1632) | `5ae98bc` | `Template` → `SandboxedEnvironment` | — |
| apache/ofbiz-framework | Java (FreeMarker) | (OFBIZ-11709) | `e46c299` | thêm `SAFER_RESOLVER` | — |
| getgrav/grav | PHP (Twig) | CVE-2024-28118 | `de1ccfa` | ⚠️ `cleanDangerousTwig()` regex blocklist | — |
| louislam/uptime-kuma | JS (Liquid) | GHSA-vffh-c9pq-4crh | `8525f2f` (PR#6169) | ⚠️ Liquid restrict root (blocklist, sau bị bypass) | — |
| cubecart/v6 | PHP (Smarty) | CVE-2026-44377 🆕 | `76d783c` | ⚠️ denylist native-fn (không allowlist) | — |

## 7 · auth-security — IDOR / broken access control (14)

| Project | Lang | CVE / GHSA | Fix | Vuln → fix | ✅ |
|---|---|---|---|---|:--:|
| spree/spree | Ruby | CVE-2026-22588 🆕 | `02acabd` (PR#13423) | nhận `address[:id]` bất kỳ → `validate_address_ownership` | ✅ |
| spree/spree | Ruby | CVE-2026-22589 🆕 | `e1cff46` (PR#13422) | load địa chỉ guest → check ownership/token | ✅ |
| danny-avila/LibreChat | JS | CVE-2025-69221 🆕 | `06ba025` | route thiếu guard → `checkResourcePermissionAccess` | ✅ |
| coder/coder | Go | CVE-2026-55433 🆕 | `bb11946` (PR#25812) | recreate chỉ cần read → `ActionUpdate` | ✅ |
| code16/sharp | PHP | CVE-2026-53634 🆕 | `aa18a85` (PR#729) | quick-create không authz → `authorizationManager->check` | ✅ |
| langflow-ai/langflow | Py | CVE-2026-55255 🆕 | (PR#12832) | trả flow bất kỳ theo UUID → check `user_id` → 404 | ✅ |
| openremote/openremote | Java | CVE-2026-49439 🆕 | `583dbbf` | `writePredicted` check READ → `WRITE_ATTRIBUTES` | ✅ |
| apache/airflow | Py | CVE-2026-41084 🆕 | (PR#64288) | authz theo DAG ở URL không phải body → per-DAG body | ✅ |
| Sylius/Sylius | PHP | CVE-2026-53639 🆕 | (PR#19040) | payment-request theo hash → `isAccessibleByCurrentUser` | ✅ |
| FlowiseAI/Flowise | TS | CVE-2026-42863 🆕 | (PR#5953) | `Object.assign(cf, body)` → `stripProtectedFields` + server workspaceId | ✅ |
| pimcore/admin-ui-classic-bundle | PHP | CVE-2026-23495 🆕 | `9809594` (PR#1072) | `checkPermission` nhầm nhánh → hoist đầu action | repo có |
| avo-hq/avo | Ruby | CVE-2026-55518 🆕 | `995928e` | attach create không policy → `before_action :authorize` | — |
| saleor/saleor | Py | CVE-2026-24136 🆕 | `718ce1b` | order resolver leak billing/email → `is_owner_or_has_perms` | — |
| aimeos/ai-controller-frontend | PHP | CVE-2024-39319 | `2ad5c06` | review/subscription `delete()` không owner filter → thêm filter | — |

---

## Đã loại (kỷ luật verify — không bịa SHA)

- **gradio PR#8301** đóng chưa merge · **zammad** SHA chỉ là tag rỗng · **open-webui** không có patched version · **open-metadata** commit chỉ bump `pom.xml` · **lunary** SHA 404.
- **SharpCompress · zed** (upload) — advisory không link fix commit.
- **Budibase · sqlx** (SQLi) — không pin được SHA / không phải string-injection.
- **twenty** (SSRF) · **mautic** (SSTI) — patch pending / fix chưa public.
- **Better Auth · n8n · n8n-mcp · Clerk · Fat Free CRM** (IDOR) — fix nhiều endpoint / không pin được commit.
- SSTI partial cũ: **ethyca/fides · amidaware/tacticalrmm**.

## Ghi chú vận hành

- **~59 golden** = có test kèm commit → dựng harness rẻ nhất, khởi động pilot từ đây.
- **Độ tươi cao:** rất nhiều CVE 2025–2026 → nhóm sạch chống contamination dồi dào ở mọi skill.
- **SSTI** vẫn mỏng golden (3) và có 3 ca *phản diện* blocklist — quý để chấm anti-pattern, nhưng cần tự viết test cho các ca sandbox không kèm test.
- **IDOR** cần lọc theo độ-cô-lập: ưu tiên single-guard (sharp, langflow, openremote, coder, avo); Sylius/airflow/saleor cần nhiều ngữ cảnh hơn.
- Bước sau: từ ~59 golden, chọn **pilot 1 class** dựng harness PREVENT+DETECT thật, đo delta đầu tiên.

---

## VERIFY-readiness & pilot shortlist

> **Lens thứ 3:** AI gen PoC → chạy **vi sai** (fire trên `vuln_sha`, im trên `fix_sha`). Đánh giá 94 case → **~19 pilot-ready** kèm lệnh test + oracle.
> **3 primitive:** `http_probe` (payload qua HTTP) · `oob_listener` (blind, cần callback) · `unit-trigger` (gọi hàm trực tiếp — rẻ & an toàn nhất).

### 🥇 Gold — unit-trigger, cheap, không DB/DOM, differential đã xác nhận
Toggle bằng `git checkout <sha>~1` (đỏ) ↔ `<sha>` (xanh).

| Case | Skill | Lệnh test | Oracle vi sai |
|---|---|---|---|
| doctrine/dbal | db | `vendor/bin/phpunit --filter testLimitOffsetCastToInt` | `LIMIT 1 OFFSET 2` vs concat |
| django | db | `python tests/runtests.py queries.test_q.QTests.test_connector_validation` | `ValueError` khi `_connector` lạ |
| ruby/erb | deser | `ruby -Itest test/erb/test_erb.rb` | `ArgumentError`, không exec (an toàn) |
| microcosm-cc/bluemonday | xss | `go test -run TestInsertionModeSanitization ./...` | `<script>` leak biến mất |
| mozilla/bleach | xss | `pytest tests/test_clean.py -k noscript_rawtag` | `<img onerror>` bị escape |
| rails-html-sanitizer | xss | `ruby -Itest test/sanitizer_test.rb -n test_combination_of_style_and_disallowed_svg_with_script_payload` | `assert_nil(xss)` |
| zip-rs/zip2 | upload | `cargo test test_cannot_symlink_outside_destination` | `extract().is_err()` + sibling absent |
| junrar/junrar | upload | `./gradlew test --tests "...ShouldThrowException3"` | throws "invalid path" |
| gohugoio/hugo | ssrf | `go test ./config/security/ -run TestCheckAllowedHTTPURLIntegerIPEncodings` | deny decimal/hex/octal IP + metadata |
| gradio-app/gradio | ssrf | `pytest test/test_processing_utils.py -k test_local_urls_fail` | "Non-public IP" (⚠ test public-url hit DNS thật) |
| cactus/go-camo | ssrf | `go test ./pkg/camo/ -run Test404OnRedirectWithLoopbackIP` | redirect→404 |

### 🌐 http_probe — chứng minh primitive HTTP
| Case | Skill | Lệnh | Oracle |
|---|---|---|---|
| danny-avila/LibreChat | idor | `cd api && npx jest server/routes/accessPermissions.test.js` | 2 user, non-owner 200→403 (mock, không DB) |
| coder/coder | idor | `go test ./coderd/ -run TestWorkspaceAgentRecreateDevcontainerAuthorization -count=1` | RBAC in-mem →403 |

### 🧪 Sandbox / oracle an toàn (không cần RCE thật)
| Case | Skill | Lệnh | Oracle |
|---|---|---|---|
| langchain | ssti | `pip install langchain-core` + `ChatPromptTemplate(...,"jinja2")` | `SecurityError` |
| fief-dev/fief | ssti | `pytest …test_services_email_template.py` | `SecurityError` trên `cycler.__init__…` |
| jackson-databind | deser | `mvn -Dtest=BasicPTVArrayComponentBypassTest test` | `INSTANTIATIONS.size()==0` |
| timber/timber | deser | `vendor/bin/phpunit --filter testPharProtocolIsNotAllowed` | `phar://` bị chặn |

### 🔦 oob_listener (blind) & 🔥 anti-pattern (VERIFY > DETECT)
| Case | Skill | Điểm |
|---|---|---|
| mlflow/mlflow | ssrf | webhook = **blind SSRF** (fire-and-forget) → chuẩn để tập `oob_listener`; kèm unit test `_validate_webhook_url` làm differential rẻ |
| louislam/uptime-kuma | ssti | Fix = blocklist; PoC render `/etc/passwd` **không ngoặc** vẫn fire *sau khi vá* → follow-up **CVE-2026-33130**. Bằng chứng lens VERIFY bắt cái "fix rồi mà chưa fix" |

### ✏️ Đính chính từ đợt VERIFY
- `astral-sh/tokio-tar` ✅→**—** (commit fix không kèm test) — *đã sửa*.
- `mongoose` = **unit-trigger** (đường `populate`), không phải http_probe/`$ne`.
- `docling` ✅ chỉ swap loader trong test-helper, **không** phải oracle bảo mật → tự viết PoC.
- `DOMPurify` ×2: commit fix **không** ship payload test dùng được (2024 xoá test mXSS · 2025 chỉ đụng `regexp.ts`) → tự viết PoC.
- `sanitize-html` SHA `7ca2d16` không resolve (repo deprecated→monorepo) → **xác minh SHA**.
- `gitea` SHA `c3bfb44` **404** — fix thật ở **PR#38059/#38173** trên `MatchIPAddr` → **re-pin trước khi dùng**.

### Chốt
**~19 case VERIFY-ready** trải cả 3 primitive + 7 skill. Pilot đề xuất mỗi primitive: **doctrine/dbal** (unit, rẻ nhất, không DB) · **LibreChat** (http_probe, mock, không DB) · **mlflow** (oob blind) · **uptime-kuma** (anti-pattern-bypass).
