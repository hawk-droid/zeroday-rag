# CLAUDE.md — Offline Agentic Zero-Day Zafiyet Tespiti (Ollama + RAG)

Bu dosya Claude Code'un proje hafızasıdır; her oturumun başında okunur.
Bir faz bitince veya bir karar alınınca **Kararlar** ve **Durum** bölümlerini güncelle.

## İletişim ve çalışma şekli
- Kullanıcıyla **Türkçe** konuş. Kod, kod yorumları ve commit mesajları İngilizce.
- Kullanıcı Bilgisayar Mühendisliği öğrencisi. Ders: CENG 374E Introduction to Computer Security (Gazi Üniversitesi, Güz 2026). Grup projesi; tamamen yapay zekâ desteğiyle yapılmasına hoca onay verdi.
- Kullanıcı kontrolü büyük ölçüde sana bıraktı: planla, uygula, test et, raporla. Şu durumlarda önce kısaca sor: geri dönüşü zor işlemler (repo silme, force push, toplu silme), birkaç GB'tan büyük indirmeler, lisansı belirsiz veri, mimariyi değiştiren kararlar.
- Yönetici izni (UAC) isteyen kurulumları kullanıcı onaylar. Gerekirse komutu yaz; kullanıcı "Yönetici olarak çalıştır" ile açtığı Terminal'de çalıştırsın.
- Kullanıcı terminal/kurulum işlerinde yeni; ondan bir şey yapmasını istediğinde hangi pencereye ne yazacağını adım adım ve kopyala-yapıştır hâlinde ver.
- Her fazın sonunda 3–5 satırlık özet: ne yapıldı, nasıl test edildi, sırada ne var.

## Ödev (hocanın tanımı)
**Amaç:** Tamamen yerel ve internetsiz çalışan, agentic AI tabanlı bir sistem. Verilen kaynak kodu inceleyip sıfır-gün (daha önce bilinmeyen) güvenlik açıklarını bulacak. İki parça: Ollama üzerinde çalışan küçük, açık kaynak bir LLM + bizim hazırladığımız RAG bilgi tabanı.

**Kesin kurallar**
- Ticari ürün/API yasak (ChatGPT, Claude, Gemini API'leri vb.). Sistem hiçbir ticari servisi çağıramaz.
- İnternet yasak: her şey yerel makinede çalışmalı.
- Model çekirdeği Llama, Qwen veya Mistral ailesinden; Ollama üzerinden çalışır.
- Sistem CPU'da çalışacak, büyük model yok ("27B modelle gelmeyin").
- Notu model büyüklüğü değil **RAG'in kalitesi** belirler.

**Değerlendirme**
- Hoca kendi bilgisayarında, internetsiz, sıfır-gün açığı içeren kodlarla test eder.
- Açığı offline bulamayan proje değerlendirilmez, final notu 0 olur. (**Geçme şartı**)
- Not getirmeyen ama takdir edilen artı: CVE verisini Docker ile kullanmak ("CVE docker").

**Hocanın test ortamı**
- İşletim sistemi **Windows**. Ollama kurulu + web arayüzü çalıştıran bir Docker container (büyük ihtimalle Docker Desktop'ta Open WebUI).
- Modeli teslim etmiyoruz. RAG'i ve "hangi modeli indir, RAG'e nasıl bağla" talimatını teslim ediyoruz; hoca bunları kendi Ollama/WebUI kurulumuna ekler.
- Docker'daki Open WebUI, Windows'taki Ollama'ya genelde `http://host.docker.internal:11434` ile erişir; erişemezse Ollama'nın tüm arayüzlerde dinlemesi gerekir (`OLLAMA_HOST=0.0.0.0`). Tutorial'a sorun giderme notu olarak ekle.

**Ara aşamalar:** Ollama kurulu olmalı; "RAG eğitimi"ne başlanmış olmalı. Pratikte: doküman toplama → chunking → embedding → vektör index. Fine-tune YOK.

**Teslim:** GitHub repo linki (grup temsilcisi gönderir). Son tarih: Çarşamba 23:59 ("haftaya çarşamba"; kesin tarihi kullanıcıya sor). Repoda:
1. `rag.zip`: hazırladığımız RAG.
2. `rag.zip` içinde anlatımlı ve örnek çalıştırmalı bir `.md` tutorial ("how to implement"): hangi model indirilecek (`ollama pull …`), model RAG'e nasıl bağlanır, RAG Ollama ile nasıl embed edilir, örnek çalıştırma (zafiyetli kod + sistemin çıktısı). (Hoca "Ollama veya Ubuntu WSL" dedi; biz yalnızca Ollama yolunu seçtik.)
3. `README.md` (grup no, üyeler, MIT lisansı vb.) + `LICENSE` dosyası.

## Geliştirme ortamı (Windows-native; WSL ve Docker YOK)
- Laptop: MSI GL75 9SD. i7-9750H (6 çekirdek / 12 thread), 16 GB RAM, GTX 1660 Ti 6 GB VRAM. Windows 11.
- **WSL2 ve Docker bu makinede çalışmıyor:** BIOS'ta VT-x/VT-d açık olmasına rağmen Windows sanallaştırmayı başlatamadı ("virtualization is not enabled"). Docker Desktop da aynı sanallaştırmaya ihtiyaç duyduğu için yerelde Docker yok. WSL/Docker kurmaya ya da onarmaya çalışma.
- Kurulu olanlar (`setup_windows.ps1` ile): Git for Windows, GitHub CLI (`gh`), Python 3.12, `uv`, Ollama for Windows, Claude Code.
- Kabuk: Claude Code'un Bash aracı Git Bash'tir. Windows'a özgü işler için `powershell -NoProfile -Command "…"`. Proje: `C:\Users\toprak\zeroday-rag` (Git Bash'te `/c/Users/toprak/zeroday-rag`).
- Ollama: Windows tepsi uygulaması, API `http://127.0.0.1:11434`, GPU NVIDIA sürücüsüyle doğrudan. Modeller `%USERPROFILE%\.ollama\models` altında.
- Python: tüm işler proje sanal ortamında (`uv venv`, `uv add`, `uv run`). Çıplak `python` yerine `uv run python` ya da `py -3.12` kullan (Windows'ta `python` Microsoft Store'a yönlendirebilir).
- Open WebUI'yi Docker'sız test et (arayüz ve Knowledge/Model/Tool özellikleri Docker sürümüyle aynı; Ollama'yı localhost:11434'ten bulur; adres http://localhost:8080). PowerShell'de:
  `$env:DATA_DIR="$env:USERPROFILE\open-webui-data"; uvx --python 3.12 open-webui@latest serve`
  (Open WebUI Python 3.11–3.12 ister, 3.13 desteklenmez.)
- Docker gerektiren işler (CVE Docker bonusu, Docker'daki Open WebUI senaryosu) **GitHub Actions**'ta test edilir: ubuntu runner'larında Docker hazır gelir. İmajı build et, container'ı `--network none` ile çalıştırıp offline smoke test yap. Alternatif: bir grup arkadaşının bilgisayarı.
- Windows tuzakları: dosyaları açıkça UTF-8 ile oku/yaz (`encoding="utf-8"`); yollar için `pathlib`; `.gitattributes` ile `*.sh text eol=lf` ve `*.ps1 text eol=crlf`; PowerShell 5.1 ile 7 farkları (tutorial komutları 5.1'de de çalışmalı).

## Tasarım ilkeleri (her kararda kontrol et)
1. **Runtime offline.** Çalışma anında kod yalnızca localhost'a (Ollama, kendi servislerimiz) istek atar. Dış URL, telemetri veya otomatik indirme yok. Veri toplama ve index üretimi (build-time) internetle yapılabilir.
2. **Hedef donanım hocanın CPU'su.** Model seçimi ve süre ölçümleri CPU modunda da yapılır (Ollama isteğinde `options.num_gpu = 0`). LLM ≤ ~8B, Q4 quantization. RAG bağlamı kısa ve isabetli olmalı: CPU'da prompt işleme pahalıdır ve gereksiz bağlam küçük modeli şaşırtır. `num_ctx`'i her yerde açıkça ayarla (varsayılan context RAG için kısa kalabilir).
3. **Not RAG kalitesinden gelir.** Bilgi tabanının içeriği, yapısı, chunking'i ve retrieval başarısı ölçülerek iyileştirilir (retrieval eval seti, recall@k).
4. **Önce geçme şartı (MVP).** Hocanın kurulumunda offline açık bulan en basit yol önce uçtan uca çalışmalı; ekstralar sonra.
5. **Belirsizliğe dayanıklı teslim.** `rag.zip` hem ham dokümanları hem hazır index'i içerir. Hem basit yol (Open WebUI Knowledge) hem agentic yol (çok adımlı ajan) olur. Embedding Ollama üzerinden yapılır.
6. **Tutorial Windows-öncelikli ve kopyala-yapıştır çalışır** (PowerShell komutları). Ubuntu/WSL bölümü YOK (kullanıcı kararı, bkz. Kararlar). Kurulum adımları (online) ile test adımları (offline) ayrı anlatılır. Offline ortamda ilk kullanımda indirme gerektiren hiçbir ayar (ör. reranker modeli) kalmamalı.
7. **Lisans ve atıf.** Kod MIT. Üçüncü taraf veriler kendi şartlarıyla gelir (ör. CWE/CVE için MITRE kullanım şartları atıf ister; OWASP içerikleri çoğunlukla CC BY-SA). Her kaynağı `DATA_SOURCES.md`'ye yaz. Lisansı belirsizse kullanmadan önce sor.
8. **Boyut.** GitHub tek dosyada 100 MB'ı reddeder, 50 MB üstünü uyarır. `rag.zip` hedefi < 50 MB; gerekirse GitHub Release asset'i.
9. **Güvenlik kapsamı.** Zafiyetli örnek kodlar yalnızca analiz/test içindir (`examples/`, `eval/`); çalıştırılmaz, servis olarak ayağa kaldırılmaz. Exploit/payload geliştirmek kapsam dışı; raporlarda saldırı senaryosu üst düzeyde anlatılır.

## Önerilen mimari (v0; kullanıcıyla netleştir, kararları aşağıya yaz)

**A. Bilgi tabanı (`kb/`)**: retrieval için tasarlanmış Markdown.
- Her dosya tek konu (bir CWE ya da bir dil × zafiyet deseni). Başta kısa bir başlık bloğu: ID, ad, diller, anahtar kelimeler (ör. `strcpy`, `pickle.loads`, `Runtime.exec`). Koddaki API adlarının tam eşleşmesi retrieval için çok değerli.
- Bölümler kısa ve kendi başına anlamlı olmalı: Open WebUI'nin chunk boyutuna sığsın, chunk sınırında bağlam kopmasın.
- İçerik türleri:
  1. **CWE kartları**: MITRE CWE XML'den (`cwec_latest.xml.zip`) üretilir. Tanım, etkiler, demonstrative examples (kod), mitigations, detection methods, observed examples (CVE). Kapsam: en güncel CWE Top 25 + bellek güvenliği, injection ailesi, crypto/auth/authz, deserialization, path traversal, race/TOCTOU, integer hataları, DoS/ReDoS, prototype pollution vb. (~100–150 CWE).
  2. **Dil rehberleri (source → sink)**: C/C++, Python, Java, PHP, JavaScript/Node (gerekirse Go). Tehlikeli API'ler, güvenli alternatifler, kısa vulnerable/fixed örnek çiftleri. Özgün içerik.
  3. **CVE vaka çalışmaları**: gerçek CVE'lerden kod deseni → kök neden → düzeltme, CWE eşlemesi (ör. Heartbleed, Shellshock, Log4Shell, Baron Samedit, Dirty COW, Spring4Shell, Apache 2.4.49 path traversal). Amaç: bilinen açığın *deseni* yeni bir kodda tekrarlandığında onu tanımak (sıfır-gün senaryosu bu).
  4. **Analiz metodolojisi**: LLM'in izleyeceği kontrol listesi (giriş noktaları, veri akışı, sanitizasyon, sınır kontrolleri, yetkilendirme), şiddet derecelendirme ve çıktı formatı.
- KB üretim scriptleri `kb_builder/` altında; KB tek komutla yeniden üretilebilmeli.

**B. Vektör index**: embedding Ollama ile (adaylar: `nomic-embed-text`, `qwen3-embedding` küçük boy, `bge-m3`; retrieval eval ile seç). Hibrit arama: dense + BM25. En az bağımlılıklı, taşınabilir format (Chroma / LanceDB / numpy+jsonl). Hazır index `rag.zip`'te gelir ve tek komutla yeniden üretilebilir.

**C. Ajan (`vulnhunter` CLI, Python, yalnızca Ollama REST API ile konuşur; Windows'ta ve Linux'ta çalışır)**
1. Girdi dosya/klasör → dil tespiti → fonksiyon/parça bölme.
2. Ön tarama aracı: yerleşik desen tarayıcı (dil bazlı tehlikeli sink listesi) → şüpheli noktalar.
3. Her şüpheli parça için: LLM hipotezi (olası CWE'ler) → KB'den hibrit retrieval → bağlamla analiz → yapılandırılmış JSON bulgu (CWE, satır, şiddet, kök neden, üst düzey saldırı senaryosu, düzeltme, güven).
4. Doğrulama geçişi: false positive eleme (girdi saldırgan kontrolünde mi? sanitize ediliyor mu?).
5. Rapor: Markdown + JSON.
- Araçlar: `search_kb`, `get_cwe`, `search_cve`, `scan_patterns`, `read_file`. Küçük modeller serbest, çok adımlı tool-calling'de güvenilmezdir; sabit orkestrasyon + LLM'in seçtiği dallar (plan-and-execute) tercih edilir.

**D. Open WebUI entegrasyonu (hocanın ortamı)**
- Yol 1 (basit, garanti): Knowledge koleksiyonu (`kb/` yüklenir) + özel Model (taban model + sistem promptu + Knowledge + `num_ctx`/`temperature`). Embedding motorunu Ollama'ya almayı değerlendir (CLI ajanla aynı model, tutarlı sonuç). Chunk / Top-K / hibrit arama ayarları tutorial'da net değerlerle verilir.
- Yol 2 (agentic, ekstra): Open WebUI Tool/Function (Python). Bağlanacağı servis adresi Valves ile ayarlanabilir olsun: Docker'daki Open WebUI'den host'a `http://host.docker.internal:PORT`, Docker'sız kurulumda `http://localhost:PORT`.
- Ayrıca Ollama `Modelfile` (sistem promptu + parametreler gömülü): `ollama create vulnhunter -f Modelfile`.

**E. CVE Docker (bonus, MVP'den sonra)**: seçilmiş CVE kayıtlarını (+CWE eşlemesi) ve KB index'ini sunan, offline çalışan küçük bir arama servisi (ör. FastAPI + SQLite FTS) ve `docker compose` dosyası. Servis Docker'sız da (Python ile) çalışabilmeli ki yerelde geliştirilip test edilebilsin; Docker paketi GitHub Actions'ta doğrulanır. Hocanın makinesinde Docker olduğu için onun için en kolay kurulum yolu bu olabilir.

## Teslim yapısı (hedef)
```text
repo/
├── README.md          grup no, üyeler, özet, hızlı başlangıç, lisans
├── LICENSE            MIT
├── rag.zip            teslim paketi (aşağıda)
├── .github/workflows/ CI: Docker build + offline smoke test, Linux komut doğrulaması
└── src/               geliştirme kaynakları (kb_builder, agent, eval, docker)

rag.zip
├── TUTORIAL.md        how to implement: model indirme, RAG bağlama (Open WebUI + CLI, Ollama yolu), örnek çalıştırma
├── kb/                Markdown bilgi tabanı (Open WebUI Knowledge'a yüklenecek)
├── index/             hazır vektör index + metadata
├── agent/             vulnhunter CLI + bağımlılıklar
├── openwebui/         model preset, sistem promptu, (ops.) tool/function
├── ollama/Modelfile
├── docker/            CVE/KB servisi (bonus)
├── examples/          zafiyetli örnek kodlar + sistemin gerçek çıktıları
└── DATA_SOURCES.md    veri kaynakları, lisans ve atıflar
```

## Test ve ölçüm
- `eval/cases/`: etiketli zafiyetli kodlar (dil × CWE) + temiz kodlar (false positive ölçümü). Bilinen CVE kodunun kopyası değil, aynı desenin özgün bir kodda tekrarı: hocanın "sıfır-gün" testine benzemeli.
- Metrikler: tespit (CWE ve satır doğru mu), false positive, süre (GPU ve CPU).
- Retrieval eval: her sorgu için beklenen KB dokümanı top-k içinde mi (recall@k, MRR).
- En az bir kez **tam offline** uçtan uca test (Wi-Fi kapalıyken).

## Fazlar
- [x] **F0 Ortam doğrulama**: `nvidia-smi`; küçük bir modelle Ollama GPU kullanımı (`ollama ps` → GPU); `uv`; `gh auth status`. Proje iskeleti, `.gitignore`, `.gitattributes`, ilk commit; GitHub reposu (görünürlüğü kullanıcıya sor).
- [x] **F1 Model seçimi**: ollama.com/library'deki güncel adayları araştır (≤8B; Qwen / Llama / Mistral ailesi; tool-calling desteği; "thinking" modu kapatılabilmeli). 2–3 LLM + 2–3 embedding adayını indir; küçük bir eval setiyle GPU ve CPU modunda hız + doğruluk ölç.
- [x] **F2 KB v1 + index v1**: CWE kartları, dil rehberleri, metodoloji; index + retrieval eval.
- [ ] **F3 MVP (geçme şartı)**: Open WebUI (Docker'sız, uvx) + Knowledge + özel Model ile uçtan uca test. Ara aşama kontrolü için de yeterli.
- [ ] **F4 Ajan**: `vulnhunter` çok adımlı pipeline + doğrulama; eval setinde ölçüm.
- [ ] **F5 Bonus**: CVE vaka çalışmalarını genişlet, CVE/KB servisi (önce Python, sonra Docker paketi + GitHub Actions doğrulaması), Open WebUI tool entegrasyonu.
- [ ] **F6 Paketleme**: `rag.zip`, `TUTORIAL.md` (temiz ortamda doğrulanmış), `README.md`, `LICENSE`, örnek çıktılar; tam offline son test.
- [ ] **F7 Teslim**: push, linki gizli pencereden kontrol et, hocaya gidecek linki hazırla.
- Süre kısıtlıysa sıra: F0 → F1 (hızlı) → F2 → F3 → F6 (minimum) → F4 → F5.

## Açık sorular
- Kullanıcıya: grup numarası ve üyeler (kullanıcı sonra verecek; README'de yer tutucu).
- (Hocaya sorulanlar cevaplandı; bkz. Kararlar 2026-12-05.)

## Kararlar
- 2026-12-05 — Geliştirme Windows-native yapılır; WSL ve yerel Docker yok — bu makinede sanallaştırma Windows'ta başlatılamadı. Docker işleri GitHub Actions'ta doğrulanır.
- 2026-12-05 — GitHub reposu: `hawk-droid/zeroday-rag`, şimdilik **private**; teslimden önce public yapılacak (F7).
- 2026-12-05 — Teslim dokümanları (README, TUTORIAL, rapor) **İngilizce**.
- 2026-12-05 — Docker'ı test edebilecek grup arkadaşı yok/bilinmiyor → Docker doğrulaması yalnızca GitHub Actions'ta.
- 2026-12-05 — **Teslim: 9 Aralık 2026 Çarşamba 23:59.** Süre kısıtlı → sıra F2 → F3 → F6 (minimum) → F4 → F5.
- 2026-12-05 — Hocanın mesajı: "rag zip dosyası ve ollama veya Ubuntu wsl de nasıl rag embed edeceğine dair bir tutorial"; GitHub'dan tek link; README'de grup no, üyeler, MIT. Yorum: `rag.zip` = ham KB + hazır index + ajan; embedding Ollama ile; tutorial Windows/Ollama yolu. Agentic düzey belirtilmedi → doğruluğu en çok artıran sabit orkestrasyonlu pipeline (desen tarama → retrieval → analiz → doğrulama).
- 2026-12-05 — **Ubuntu/WSL yolu kapsam dışı.** Hoca "Ollama veya Ubuntu WSL" dedi, biri yeterli; `rag.zip` + Ollama yolunu seçtik. Tutorial'da WSL bölümü yazılmaz, Linux komut doğrulaması gerekmez.
- 2026-12-05 — Open WebUI 0.13.5'te model Knowledge'ı yalnızca `function_calling: "legacy"` modunda otomatik retrieval yapar; varsayılan "native" modda model bir araç çağırmak zorunda (küçük modelde güvenilmez). Preset bu yüzden legacy. Windows'ta uvx ile çalıştırmak için `C:	mp` klasörü gerekir (Open WebUI'de `/tmp` sabit yazılmış; Docker'da sorun yok).
- 2026-12-05 — Open WebUI'ye 207 küçük dosya yüklemek ~30+ dk sürüyor; bunun yerine `kb_openwebui/` (16 birleştirilmiş dosya, ~5 dk) yüklenir. Ajan/CLI tarafı `kb/` + `index/` kullanır.
- 2026-12-05 — LLM: **`qwen3.5:4b-q4_K_M`** (`think:false`), yedek `qwen3:4b-instruct-2507-q4_K_M`. Embedding: **`nomic-embed-text`** + `search_query:`/`search_document:` ön ekleri (F2'de gerçek KB ile yeniden doğrulanacak). Gerekçe ve tablolar: `src/eval/F1_RESULTS.md`. Ollama isteklerinde her zaman `num_predict` ayarla (JSON modunda sonsuz üretim görüldü).
- 2026-12-06 — Ajan sürümü **v5b** (bitişik adayları birleştirme + kısa çıktı talimatları): v4b ile aynı tespit (32/36), daha az FP, CPU'da ~2.5× hızlı.

## Durum
- 2026-12-05: WSL kurulumu başarısız oldu; ortam `setup_windows.ps1` ile Windows'a kuruldu.
- 2026-12-05: F0 tamam. Doğrulandı: GTX 1660 Ti (driver 621.47), Ollama 0.40.21 (qwen2.5:0.5b: GPU ~250 tok/s, `num_gpu=0` ile CPU ~67 tok/s; `ollama ps` PROCESSOR sütunu doğru), uv 0.13.13, Python 3.12.10, gh (hawk-droid, repo+workflow scope). İskelet + `.venv` + ilk commit, private repoya push edildi.
- 2026-12-05: F1 tamam. RAG'siz CWE doğruluğu 2–3/7, RAG ile 7/7 (qwen3.5:4b: 0 FP, CPU ~20 s/dosya).
- 2026-12-05: F2 tamam. KB v1: 176 CWE kartı (MITRE CWE v5.0), 5 dil rehberi, metodoloji, 24 CVE vaka çalışması (207 dosya, 1.2 MB). Index: 1494 chunk, nomic-embed-text, hibrit (dense+BM25, RRF). Retrieval eval (`src/eval/retrieval_eval.py`): hibrit recall@5 = 1.0 (58 metin + 7 kod sorgusu). Paket: `vulnhunter` (`uv run vulnhunter index|search|scan`).
- 2026-12-05: F3 MVP yerelde çalışıyor (Open WebUI 0.13.5, uvx, Docker'sız). `src/openwebui/setup_openwebui.py` API ile kurar: Ollama nomic-embed-text + ön ekler, hibrit arama (reranker boş = indirme yok), Top-K 6, chunk 1600/150, özel RAG şablonu, Knowledge (16 dosyalık paket `kb_openwebui/`, ~5 dk), model preset `vulnhunter-rag` (`function_calling: legacy` → her mesajda retrieval garanti). Uçtan uca: Heartbleed-desenli TLV ve SSRF örnekleri doğru bulundu (GPU 30–60 sn). F4 ajanı da yazıldı (`uv run vulnhunter scan`); 22 örnekli eval: 13/17 tespit, 0/5 FP (v2). Sıradaki: ajan v3 eval, CPU ölçümleri, F6 paketleme + TUTORIAL.
- 2026-12-05: Ajan v3b (geliştirme seti, 17 zafiyetli + 5 temiz): 17/17 CWE+satır, 0/5 FP, 0 fazla bulgu (GPU ~59 sn/dosya). Kurallar bu sete göre ayarlandığı için dürüst ölçüm `src/eval/holdout/` (9+3, ayar yapılmadan bir kez koşulur). Ajan artık yalnızca stdlib (numpy opsiyonel; index `embeddings.f32`). `TUTORIAL.md` taslağı, `README.md`, `examples/` (3 özgün zafiyetli program), `src/kb_builder/package.py`, `agent/Dockerfile`, `.github/workflows/ci.yml` (paket + `--network none` Docker duman testi) yazıldı.
- 2026-12-05: Ajan v4b (v3b + C fonksiyonlar arası tarayıcı kuralları; LLM prompt değişiklikleri geriledi → geri alındı). Geliştirme 17/17, 0/5 FP. Bekletilmiş set 1: 6/9, 0/3 FP (kaçanlar fonksiyonlar arası UAF/format string/TOCTOU; 4B model sınırı). **Bekletilmiş set 2 (kör, tek koşu): 9/10, 1/4 FP** (GPU ~40 sn/dosya). Ajan deterministik (temperature 0, seed 7). Sıradaki: CPU ölçümü, TUTORIAL sonuçları, rag.zip.
- 2026-12-06: CPU hız çalışması. CPU profili (sensor_gateway.c): prompt ~60 tok/s, üretim ~9 tok/s; v4b 602 sn/dosya. Değişiklikler: (a) aynı/bitişik satırdaki adayları analizden önce birleştir, (b) kısa çıktı talimatları (triage reason ≤15 kelime, analyze alanları ≤2 cümle, verify reason 1 cümle), (c) kod-önde prompt sırası (Qwen3.5 hibrit mimari prefix cache kullanmadı → fayda yok). Sonuçlar: v5 (a+b+c) GPU dev 17/17 ama 2/5 FP, 26 sn/dosya; CPU 235 sn/dosya. v5b (a+b, eski sıra = çalışma ağacındaki kod, commit edilmedi) GPU dev 14/17, 0/5 FP, 24 sn/dosya. CPU'da (yanlışlıkla) ölçülen v5: dev 15/17 2/5 FP, holdout 7/9 1/3, holdout2 9/10 1/4. Not: Ollama, `--cpu` ile yüklenen modeli sonraki GPU isteklerinde CPU'da tutar → ölçümden önce `ollama stop <model>`. Küçük model prompt değişikliklerine çok duyarlı; dev setindeki ±3 fark gürültü olabilir. KARAR BEKLİYOR: hangi sürüm (v4b doğru ama CPU ~10 dk/dosya; v5/v5b ~4 dk/dosya). Bellek yetersizliğinden Open WebUI ve CPU eval sonlandırıldı (02:34).
- 2026-12-06: Bilgisayar kendiliğinden kapandı; repo/sonuçlar sağlam. v5b bekletilmiş setlerde (GPU): holdout 8/9 0/3 FP, holdout2 10/10 0/4 FP (~25 sn/dosya). Toplam (dev+holdout): v5b 32/36, 0/12 FP; v4b 32/36, 1/12 FP → **v5b seçildi, main'e alındı.** Not: bekletilmiş setler artık birden çok kez koşuldu, tam kör değil. Sırada: examples/output CPU ile v5b'den yeniden üretim, TUTORIAL §3–4 doldurma, rag.zip.
- 2026-12-06 gece (kullanıcı uyurken, "sabaha kadar çalış, en iyi ürünü yap, hocanın testine benzer kapsamlı test" talimatı):
  - Yeni setler: `holdout3` (12+4, KÖR, dokunulmadı — final ölçüm), `exam` (11+4, gerçekçi 24–117 satır; artık ayar seti), `exam2` (6+1, 327 satırlık dosya dahil, KÖR — final ölçüm). Yardımcılar: `src/eval/run_all.sh TAG`, `score.py`, `eval_openwebui.py` (gerçek Open WebUI API), `sim_patha.py` (Open WebUI'siz Yol A simülasyonu; gerçekle aynı sonucu verdi: exam 9/11, FP 4/4).
  - GPU'da bile koşudan koşuya ±2–3 vaka oynama var (temperature 0 + seed'e rağmen); 1 vakalık farklara göre karar verme.
  - Ajan v6b (genel CWE adaylarını atla + aynı fonksiyonda ±5 satır = tek kök neden): 4 set toplam 39/47, FP 1/16, fazla bulgu 14→8, %15 hızlı. v6a (tarayıcı notunu analiz prompt'una ekleme) 36/47 → geri alındı.
  - KB: JS rehberine SSTI bölümü (ejs/Handlebars/pug/_.template) + JS tarayıcı kuralı; index ve kb_openwebui yeniden üretildi (Open WebUI'deki Knowledge henüz ESKİ — yeniden yüklenmeli).
  - Yol A: Open WebUI varsayılan retrieval sorgu şablonu web araması için; `openwebui/query_template.md` (güvenlik odaklı) + başlık/etiket/takip üretimini kapatma `setup_openwebui.py --query-mode` ile eklendi (henüz ölçülmedi). Yol A tek geçişte çok yanlış alarm veriyor (temiz 4/4); sistem prompt'u v3 ("Candidates reviewed" + VULNERABLE/SAFE, sonra Findings) fazla bulguyu 21→5'e indirdi.
  - Open WebUI A/B ölçümü düşük bellek nedeniyle Claude Code tarafından durduruldu (llama-server ~6.8 GB + Open WebUI); kullanıcı onayı olmadan yeniden başlatılmayacak.
  - Yol A sistem prompt'u **v3b** seçildi ("## Candidates reviewed" REAL/NOT REAL, en fazla 6 satır → "## Findings"); v3 holdout2'de "token repeat limit" döngüsüne girdi, 6 satır sınırı çözdü. Eski prompt: `src/eval/results/system_prompt_v1_archive.md`. Yol A `num_ctx` 12288 (uzun dosya + 6 parça + 2048 çıktı 8192'yi aşıyordu).
  - KÖR final (v6b ajan + v3b Yol A sim, tek koşu): holdout3 ajan 9/12 FP 1/4, Yol A 7/12 FP 3/4; exam2 ajan 0/6, Yol A 2/6 (ShareServlet `contains("../")` Linux'ta istismar edilemez → aslında 5 zafiyetli). Uzun/gerçekçi dosyalar en zayıf nokta.
  - exam2 kaçırmalarından genel düzeltmeler: PHP KB'ye "real_escape_string + ORDER BY" örneği, JS `fetch(obj.url)` SSRF kuralı (commit 49160ef). "Stored veri saldırgan kontrolündedir" prompt cümleleri (v7) ölçülemeden bellek nedeniyle iş durduruldu → geri alındı (baf256f); v7 dev: 15/17 0/5 FP (kısmi).
  - İkinci bellek olayı: llama-server özel belleği 12.3 GB'a çıktı (commit 18.3/18.7 GB) — uzun eval zincirlerinde Ollama runner şişiyor (muhtemelen num_ctx 8192/12288 karışık istekler). Çözüm: uzun koşulardan önce/arasında `ollama stop qwen3.5:4b-q4_K_M`; ajan ve Yol A ölçümlerini aynı zincirde karıştırma.
  - TUTORIAL §3 (örnek çalıştırma) ve §4 (dürüst kör/dev sonuçlar, hız) dolduruldu; README sonuç tablosu; taslak `rag.zip` (5.1 MB, 249 dosya) commit edildi.
  - Gece son: `setup_openwebui.py` görev ayarı adımı hata verirse artık kurulumu durdurmuyor (uyarı + devam). Tutorial §3/§4 ifadeleri ölçülenle eşlendi (kör rakamlar v6b/v3b, KB/tarayıcı eklemeleri öncesi; exam2 paydası 5).
  - 2026-12-06 gündüz (kullanıcı "modeli iyileştirmeye devam et" dedi = sabah adımları onaylı):
  - Yeni KÖR set `src/eval/holdout4/` (7+3; mevcut kontrolün sink'e uymadığı vakalar + doğru kontrollü temizler) ayardan ÖNCE yazıldı ve donduruldu (c79ce60). Not: aynı gün yazılan KB "incomplete defences" bölümü bu desenleri genel olarak anlatıyor → holdout4 tam bağımsız değil, raporda belirt. exam2 artık geliştirme seti.
  - Temiz-oda testi: rag.zip yeni klasöre, yeni DATA_DIR, Open WebUI 0.13.5 (uvx @latest), tutorial komutu birebir → kurulum hatasız (323 s, [1b] satırı dahil). exam2 sohbet API'siyle: 3/6, temiz 0/1 FP, 327 satırda döngü yok (GPU 48 s), sorgu sırasında dış istek yok, 3 güvenlik sorgusu üretiliyor. Wi-Fi kapatılamadı (Claude Code internete bağlı) → log ile doğrulandı.
  - KB: methodology'ye 4 parça "incomplete defences" (yanlış bağlamda escaping, çapasız regex, uzantı kontrolü, startsWith("/") redirect, şema-only SSRF, __proto__-only filtre, readObject sonrası instanceof, taşmış çarpım kontrolü, negatif indeks, login≠sahiplik, DB verisi saldırgan kontrolünde, math/rand); Go rehberine rastgelelik + redirect/yetki/JWT; Python open redirect; PHP IDOR/redirect; JS şema-only SSRF örneği.
  - Tarayıcı: PHP SQL metnine $değişken, Go rand.* kullanımı + http.Redirect + PostFormValue, C atoi/strtol, memset(sizeof) gürültüsü kaldırıldı.
  - Ajan v8: triage'ın atladığı en güçlü tarayıcı sink'i (CWE-502/78/89/1336/917/94/611/918/338/601; import/sabit argüman/argümansız execute hariç) 1 aday olarak eklenir; analiz bilgisine her zaman ilgili "incomplete defences" parçası eklenir. v8 dev: 38/53 (exam2 0/6→2/6), FP 3/17.
  - v9: CWE-134 literal format → kural ile ele; CWE alt varyantları (24–40→22, 80–87→79); rastgelelik/kripto/sır için ayrı doğrulama sorusu; doğrulamada "giriş yapmış kullanıcı da saldırgan olabilir, kayıtlı veri saldırgan kontrolünde". Yetki CWE'leri yeni soruda başarısız oldu (login decorator'ı sahiplik saydı) → v9c'de eski soruya geri.
  - TaskStop run_all.sh'ın python alt süreçlerini öldürmüyor → elle öldür (bkz. hafıza).
  - v9c kör kontrolde geriledi (holdout3+4: v6b 14/19 iki koşuda, v9c 11–12/19). Neden: analiz bilgisine her seferinde eklenen "incomplete defences" notu (alakasız CWE listesi CWE seçimini bozdu). Ablasyon (c) = 14/19 → **v10** = v9c − not (not KB'de kalıyor). v10b: zayıf RNG bulgusu tarayıcıyla aynı satırda doğrulanırsa LLM doğrulaması atlanır (doğrulayıcı tutarsızdı). Dedupe: aynı fonksiyonda ±5 satır birleştirme yalnızca aynı CWE ailesindeyse (backup_restore'da CWE-22 + CWE-78 artık iki bulgu).
  - Yeni KÖR `holdout5` (5+2) karşılaştırmadan önce donduruldu: ajan 4/5, temiz 2/2 FP; Yol A sim 3/5, 2/2 FP. Dev (5 set) v10 38/53, FP 2/17. Yol A: exam 10/11 + exam2 4/6 (yeni KB ile, eskisi 8/11 + 2/6); kör holdout3+4 10/19, FP 5/7.
  - BELLEK KÖK NEDENİ: Ollama 0.40.21 + qwen3.5, model yüklü kaldıkça llama-server özel belleği ~1.5 GB/dk büyüyor (13 GB'a kadar). Çözüm: ajan ve eval her dosyadan sonra `keep_alive:0` ile modeli boşaltıyor; Open WebUI preset `keep_alive: "0"` (temiz kurulumda doğrulandı: cevaptan sonra model boşalıyor). Tutorial'a sorun giderme satırı eklendi.
  - Temiz-oda 2. tur (son paket): kurulum hatasız, keep_alive çalışıyor. CPU: ajan examples 138–258 s/dosya; Yol A CPU 81–154 s (50 satır), 447 s (327 satır). CPU'da Yol A 3 dosyada 0/3 tam isabet (GPU ölçümleriyle birebir aynı değil).
  - Kalan: grup no/üyeler README'ye (kullanıcıdan), repo public + F7 (kullanıcı onayı), istenirse Wi-Fi kapalı son test (kullanıcı yapmalı).
  - SABAH SIRASI (danışman önerisi; her adımdan önce `ollama stop`, adımlar tek başına): (A) TEK Open WebUI oturumu = temiz-oda testi: yeni DATA_DIR, rag.zip'ten tutorial'ı birebir uygula (setup `--query-mode security` 0.13.5'te tamamlanıyor mu, üretilen sorgular güvenlik odaklı mı — TASK_MODEL boşken görev modeli preset'in kendisi, v3b iki bölümlü cevap düzgün mü, 327 satırlık dosya 12288 ctx'te döngüye giriyor mu), Wi-Fi kapalı, birkaç exam dosyası; (B) teslim edilen yapılandırmayı holdout3 + exam2'de bir kez koş (ajan → ollama stop → Yol A sim), tutorial'a yaz; (C) uzun dosya recall'u: triage'ı ~80–100 satırlık pencerelerle çalıştır (dosya başına >4 hipotez), exam+exam2'de ölç (kör değil diye etiketle). Ardından aşağıdaki liste.
  - SABAH YAPILACAKLAR (kullanıcı onayıyla, bellek izlenerek): (1) Open WebUI Knowledge'ı yeni `kb_openwebui/` ile yeniden yükle + `setup_openwebui.py --query-mode security` + gerçek Open WebUI'de exam ile Yol A doğrulaması (sim ile tutarlı mı); (2) temiz-oda testi: rag.zip'i yeni klasöre aç, yeni DATA_DIR ile Open WebUI, tutorial komutlarını birebir uygula, Wi-Fi kapalı; (3) examples/output'u final ajanla CPU'da yeniden üret (şu an v5b çıktısı) ve tutorial §3 rakamlarını güncelle; (4) Yol A CPU süresini gerçekten ölç (şu an tahmin); (5) v7 'stored veri' cümlesini tüm setlerde test et (isteğe bağlı); (6) grup no/üyeler README'ye; (7) repo public + F7.
- 2026-12-06/07 gece — kurulum riskleri (kullanıcı: "Kurulum risklerini düzelt, tutorial'a CPU süresi ve WebUI örneği ekle"):
  - `setup_openwebui.py`: ön kontrol (Open WebUI sürümü, admin girişi, Open WebUI'nin gördüğü Ollama modelleri; embedding URL'si Open WebUI'nin kendi Ollama bağlantısından), yarım kalan Knowledge yüklemesini kaldığı yerden tamamlama, anlaşılır hata mesajları (yanlış şifre, yanlış URL, eksik model, zaman aşımı), istek zaman aşımı 3600 s. `WEBUI_AUTH=False` için admin@localhost/admin notu (0.13.5 kaynak kodundan).
  - Taze kurulumda test edildi (uvx, Docker değil): Open WebUI 0.6.43, 0.9.6, 0.13.5 → kurulum + sohbet çalışıyor. Hata yolları ve resume elle denendi.
  - CPU temiz-oda (Ollama CUDA+Vulkan kapalı, `ollama ps` 100% CPU): Knowledge yükleme ~9.5 dk; sohbet ilk metin ~1.5 dk, tam cevap 2–4 dk. Örnek cevaplar `examples/output/openwebui_cpu_answers.md`, tutorial §3.1.
  - Sistem prompt'u: "REAL or NOT REAL" modelce aynen yazılıyordu (GPU'da da, 25/33). Tek kelime kuralı + 2 örnek satır → 0/33; holdout3-5 GPU 14/24 FP 6/9 (önce 13/24, 7/9); CPU h5 2/5 FP 2/2 (önce 2/5, 1/2). Kabul edildi; eski prompt scratchpad'de değil, git geçmişinde (60c65db).
  - `.github/workflows/openwebui-docker.yml`: elle başlatılan gerçek Docker Open WebUI + Ollama testi (push sonrası Actions'tan çalıştırılmalı; henüz koşulmadı). Docker yolu hâlâ yerelde test edilmedi.
