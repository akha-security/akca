# AKCA — Modül mantığı ve kapsama denetimi

**5 Aralık 2026.** Kapsam: 92 modülün ayrı ayrı katalog/kanıt kaydı, benchmark etiketleri ve ortak tamamlanma davranışı. GUI, hedef trafiği ve açık yeniden üretimi kapsam dışı. Modüllerin aktif tespit tekniklerinin etkililiği veya gerçek hedefte açık kaçırma oranı bu incelemeyle ölçülmedi. Üretim kaynakları değiştirilmedi.

**Düzeltme notu:** Aşağıdaki bulgular orijinal davranışı belgeliyor. Sonraki değişiklik, eksik/tekrar eden benchmark kayıtlarını reddeder; etiketleri çalıştırılmış sonuçlardan ayırır; ölçüm paydalarını saklar ve modülün bulgu sayısıyla kapsam durumunu ayrı tutar. Yeni durum kaydı mevcut iş planlama defterini değiştirmez. Uçtan uca recall bu değişiklikte ölçülmedi.

## Doğrulanmış mantık hataları

### 1. Bir bulgu, aynı hedefteki sonuçsuz kontrolü gizleyebiliyor — yüksek

`classifyTargetRun` bulgu sayısına bakıp `completed` döndürüyor; sonuçsuzluk kontrolü daha sonra. Çevrimdışı girdide sonuçsuzluk ve gerekçe sabitken bulgu sayısı 0 ise `inconclusive`, 1 ise `completed` oldu. İptal/yarım kalma kontrolü ise ayrı ve öncelikli kaldı. `completed` hedefler birbirinden bağımsız olarak test edilmiş kapsam sayacına giriyor; bulgu sayısını bu sayaçla eşitlemek doğru değil.

- **Öneri:** Bulguyu kaybetmeden kapsam durumunu ayrı taşı. “Bulgu var” ve “değerlendirme eksik/sonuçsuz” aynı anda gösterilebilsin.
- **Kaynak:** `engine/internal/modules/module_runner.go:48–76,247–261`. Bu test gerçek hedef veya tespit tekniği kullanmadı.

### 2. Kalite kapısı eksik veya tekrarlı sonuç satırlarını ayırt etmiyor — yüksek

Aynı sabit etiketleri kullanan çevrimdışı kontrolde bir pozitif senaryonun sonuç kaydı gelmediğinde recall %100 olarak hesaplandı ve tam korpus kalite kapısı kabul verdi. Aynı senaryonun kaydı açıkça tespit edilmemiş olarak eklenince recall %50 oldu ve kapı reddetti. Aynı başarılı sonuç kimliği tekrarlandığında da aynı kaçırma kaydı yerinde kalırken recall %50’den %90’a çıktı ve kapı kabul verdi. Özet kaydı da tamamen çıkarıldığında kapı 11 kontrolü hiç yapmadan kabul verdi. Bu bulgu doğrudan kalite fonksiyonunun kayıt kabulüyle ilgilidir; normal benchmark yürütücüsünün bu biçimde eksik dosya ürettiği gözlenmedi.

- **Öneri:** Her beklenen senaryo kimliği için tam bir sonuç kaydı iste; eksik, yinelenen ve beklenmeyen kimlikleri ayrı raporla. “Tespit edilmedi” ile “çalıştırılmadı / ölçülemedi” aynı durum olmasın. Zorunlu özet yoksa tam korpus kapısı geçmesin.
- **Kaynak:** `engine/internal/benchmark/lab.go:441–484,510–542`. Normal yürütücünün özet eklediği yer: `lab.go:319–332`.

### 3. Korpus etiketi, çalıştırılmış test sayısıyla karışıyor — yüksek

Hiç sonuç kaydı verilmediğinde bile pozitif/negatif etiketleri tanımlı örnek modül için korpus %100 gösterildi. Hiç örnek olmadığında oran yardımcıları FPR ve %95 üst sınırı 0 döndürüyor; bu değerler sıfır yanlış pozitif gözlendiği anlamına gelmiyor. Mevcut 98 senaryo tanımı, 92 modülün yalnızca 13'ünde iki etiket türünü birden sağlıyor.

- **Öneri:** Tanımlı etiket kapsamı, çalıştırılan sonuç kapsamı ve ölçüm sayılarını ayrı alanlar olarak sakla. Geçerli payda yoksa oranları `ölçülmedi` olarak taşı; toplulaştırmayı buna göre tanımla.
- **Kaynak:** `engine/internal/benchmark/lab.go:549–581,635–666`.

## Koddan görülen, henüz uçtan uca sınanmamış riskler

- **Karma kapsama:** Aynı modülde test edilen hedefler ve erişim engeli alan hedefler bir aradaysa son durum `completed` kalabilir; buna rağmen engel sayısı ayrı bir alanda zaten var. Bu etiket tek başına “tam kapsama” demek değildir. Modül özetinde tam/eksik kapsama ayrımını engel sayısıyla birlikte göster. Kaynak: `engine/internal/modules/module_runner.go:258–276,305–345`.
- **Devam kaydı:** Modül hedefi için `completed`, `blocked`, `skipped` ve `inconclusive` aynı boolean tamamlanma kaydına gidiyor. Bu kayıt iş tekrarını önlemek için kullanılıyor; durum geçmişi yerine okunursa ayrımlar kaybolur. Devam kaydında iş tekrarını önleyen anahtar ile denetim sonucunu ayrı tut. Kaynak: `engine/internal/modules/module_runner.go:247–256`, `engine/internal/modules/incremental.go:13–43,58–74`, `engine/internal/app/vulnmodules.go:146–151,259–263`.
- **Özetler arasında tutarsızlık:** Kullanılamayan yetenek, genel kalite kapısında pozitif senaryoya FN ekleyebiliyor; yürütücünün modül ve özet sayaçları ise aynı kaydı hiç saymadan geçiyor. Biri “uçtan uca teslim edilen sonuç”, diğeri “çalışabilen örneklerde ölçüm” olarak ayrı isimlendirilmedikçe oranlar kolayca yanlış okunur. Kaynak: `engine/internal/benchmark/lab.go:221–233,243–257,280–311,464–472`.

## 92 modül — tek tek kontrol

“Etiket” modül için benchmark tanımında bulunan pozitif/negatif sayısıdır, çalıştırma veya başarı değil. “İki etiket var” demek modülün FN/recall ölçümünün bu turda yapıldığı anlamına gelmez. Tüm modüllerde kayıt ve politika eşleşmesi canlı Go kataloğundan kontrol edildi; **her modülün aktif davranışını ayrı ayrı çalıştırmadım**. Risk sütunu önceki statik incelemeden gelen modüle özgü hipotezdir; doğrulanmış hata sayısı değildir. “Manifest önkoşulu” bir tanım alanı; çekirdek listedeki bir modülde bu alanın olmaması, gerçek önkoşullarının bulunmadığını göstermez.

| Modül | Kayıt | Manifest önkoşulu | Kayıtlı kanıt türleri | Pozitif / negatif etiket | Ölçüm boşluğu | Modüle özgü önceki risk notu |
|---|---|---|---|---|---|---|

| `account_enum` | group-C | Var | differential_replay, timing | 1 / 1 | İki etiket var; çalıştırma ölçülmedi | Dil, hız sınırı veya sayfa şablonu hesap farkı gibi görünür |
| `account_recovery` | group-D | Var | state_mutation | 0 / 0 | İki etiket de yok | İşlem kabul metni gerçek değişiklik sanılır |
| `actuator` | group-D | Var | content_evidence | 0 / 0 | İki etiket de yok | Sağlık verisi veya genel JSON yönetim verisi sayılır |
| `api_exposure` | group-C | Var | content_evidence | 0 / 0 | İki etiket de yok | SPA kabuğu, kamusal demo veya genel anahtar adı |
| `api_versioning` | group-D | Var | content_evidence | 0 / 0 | İki etiket de yok | Aynı backend'e yönlenen uyumlu sürüm risk sanılır |
| `backup_archives` | group-D | Var | content_evidence, file_retrieval | 0 / 0 | İki etiket de yok | Soft-404 veya demo arşivi |
| `bfla` | group-B | Var | identity_boundary, state_mutation | 0 / 0 | İki etiket de yok | Rolün zaten kullanabildiği işlev |
| `blind_xss` | core-list, group-A | Var | oast_callback | 0 / 0 | İki etiket de yok | Önizleme botu veya eski olay |
| `broken_auth` | group-C | Var | anonymous_access | 1 / 1 | İki etiket var; çalıştırma ölçülmedi | Giriş kabuğu, ortak kamusal kaynak |
| `business_logic` | group-D | Var | state_mutation | 0 / 0 | İki etiket de yok | Beklenen iş kuralı veya başarısız deneme |
| `cache_deception` | group-C | Var | differential_replay | 0 / 0 | İki etiket de yok | Yalnız istemciye özel cache veya statik içerik |
| `cache_poisoning` | group-C | Var | differential_replay | 0 / 0 | İki etiket de yok | Origin varyantı veya normal kişiselleştirme |
| `cicd_exposure` | group-D | Var | content_evidence | 0 / 0 | İki etiket de yok | Halka açık badge/örnek yapılandırma |
| `client_ssti` | group-D | Var | dom_execution | 0 / 0 | İki etiket de yok | Statik ifade, doküman veya metin |
| `cloud_native_exposure` | group-B | Var | content_evidence | 0 / 0 | İki etiket de yok | Örnek JSON veya izin reddi zarfı |
| `cloud_posture` | group-D | Var | content_evidence | 0 / 0 | İki etiket de yok | Kasıtlı kamusal uç nokta |
| `cloud_storage` | group-D | Var | content_evidence | 0 / 0 | İki etiket de yok | Kamusal varlık deposu ya da genel hata |
| `cloud_takeover` | group-D | Var | content_evidence | 0 / 0 | İki etiket de yok | Geçici DNS, yeniden yönlendirme, park sayfası |
| `command_injection` | core-list | Kayıtta yok | differential_replay, timing, oast_callback, runtime_trace | 0 / 0 | İki etiket de yok | Sabit çıktı, throttling veya ortak hata |
| `cookie_security` | group-D | Var | configuration_evidence | 0 / 0 | İki etiket de yok | Hassas olmayan veya yalnız yerel çerez |
| `cors` | group-C | Var | header_evidence, configuration_evidence | 0 / 0 | İki etiket de yok | Halka açık kaynak veya credentials yokluğu |
| `cpdos` | group-B | Var | content_evidence, differential_replay | 0 / 0 | İki etiket de yok | Geçici edge hatası veya origin kesintisi |
| `crlf` | group-D | Var | header_evidence | 0 / 0 | İki etiket de yok | Normalizasyon veya sıkıştırılmış yansıma |
| `csrf` | group-C | Var | state_mutation | 0 / 0 | İki etiket de yok | SameSite/Origin veya token engeli; değişmeyen durum |
| `csti_detection` | group-B | Var | dom_execution | 0 / 0 | İki etiket de yok | Kaçışlı ifade veya normal şablon metni |
| `debug_admin` | group-D | Var | content_evidence | 0 / 1 | Pozitif etiket yok | Kamusal giriş ekranı veya örnek panel |
| `devops_exposure` | group-D | Var | content_evidence | 0 / 0 | İki etiket de yok | Kamusal durum sayfası veya demo belge |
| `file_upload` | group-B | Var | file_retrieval | 0 / 0 | İki etiket de yok | Kabul ekranı, yeniden kodlanan medya veya yanlış nesne |
| `firebase_misconfig` | group-B | Var | content_evidence | 0 / 0 | İki etiket de yok | Kamusal dağıtım verisi veya ret cevabı |
| `framework_debug` | group-B | Var | content_evidence | 0 / 0 | İki etiket de yok | Doküman örneği, WAF hatası veya sahte hata |
| `git_recovery` | group-D | Var | content_evidence | 0 / 0 | İki etiket de yok | Örnek referans, soft-404 veya ders materyali |
| `graphql` | group-D | Var | schema_exposure, content_evidence | 0 / 2 | Pozitif etiket yok | Kasıtlı kamusal şema, genel hata veya demo |
| `grpc_scan` | group-B | Var | content_evidence | 0 / 0 | İki etiket de yok | Sırf servis tanıtımı veya proxy cevabı |
| `host_header` | group-B | Var | header_evidence | 0 / 0 | İki etiket de yok | Kanonik redirect veya normal proxy şablonu |
| `host_poisoning` | group-D | Var | header_evidence | 0 / 0 | İki etiket de yok | Kanonik URL, özel cache veya örnek çıktı |
| `hpp` | group-C | Var | state_mutation, differential_replay | 0 / 0 | İki etiket de yok | Belgelenmiş son/ilk değer davranışı |
| `http_methods` | group-D | Var | file_retrieval, header_evidence | 0 / 0 | İki etiket de yok | OPTIONS/405 izin listesi veya proxy yanıtı |
| `http_smuggling` | group-B | Var | protocol_desync | 0 / 0 | İki etiket de yok | Bağlantı kapanması, edge normalizasyonu, zaman sapması |
| `idor` | group-B | Var | identity_boundary, state_mutation, differential_replay | 0 / 0 | İki etiket de yok | Ortak nesne, kamusal veri veya iki kimliğin de erişim izni |
| `iis_discovery` | group-B | Var | content_evidence | 0 / 0 | İki etiket de yok | Statik hata, proxy eşlemesi veya marka metni |
| `improper_auth` | group-C | Var | anonymous_access | 0 / 0 | İki etiket de yok | Kamusal rota ve giriş sayfasının 200 dönmesi |
| `insecure_deserialization` | group-D | Var | differential_replay, oast_callback, runtime_trace | 0 / 0 | İki etiket de yok | Genel 500, tip hatası veya güvenli ayrıştırıcı reddi |
| `jsonp_callback` | group-B | Var | cross_origin_read | 0 / 0 | İki etiket de yok | JSONP kamusal içerik veya sırf callback formatı |
| `jwt` | group-C | Var | identity_boundary, differential_replay | 1 / 1 | İki etiket var; çalıştırma ölçülmedi | Geçersiz token ile kamusal uca erişim |
| `known_cve` | group-D | Var | differential_replay, oast_callback, runtime_trace | 0 / 0 | İki etiket de yok | Backport, maskelenmiş banner veya ürün karışması |
| `ldap` | group-D | Var | differential_replay | 0 / 0 | İki etiket de yok | Baseline’da aynı hata veya WAF cevabı |
| `ldap_xpath_injection` | group-D | Var | differential_replay, header_evidence, runtime_trace | 0 / 0 | İki etiket de yok | Tek genel hata iki sınıfa da eşleşir |
| `lfi` | group-B | Var | differential_replay, file_retrieval, runtime_trace | 1 / 17 | İki etiket var; çalıştırma ölçülmedi | Dokümantasyon çıktısı, hata sayfası veya örnek kaynak |
| `llm_injection` | group-D | Var | content_evidence | 0 / 0 | İki etiket de yok | Modelin normal varyansı, metni tekrar etmesi veya ret şablonu |
| `mass_assignment` | group-C | Var | state_mutation, differential_replay | 1 / 1 | İki etiket var; çalıştırma ölçülmedi | Sunucunun yalnız eko etmesi ya da zaten var olan değer |
| `nextjs_bypass` | group-B | Var | content_evidence | 0 / 0 | İki etiket de yok | Login kabuğu, referans içeriği veya rewrites |
| `nginx_alias` | group-B | Var | content_evidence | 0 / 0 | İki etiket de yok | Proxy fallback veya örnek dosya |
| `nosql` | core-list | Kayıtta yok | differential_replay, timing | 0 / 0 | İki etiket de yok | Genel JSON hata zarfı veya dinamik arama sonuçları |
| `oauth` | group-C | Var | differential_replay | 1 / 1 | İki etiket var; çalıştırma ölçülmedi | Beklenen redirect veya giriş şablonu |
| `oauth_flow_audit` | group-B | Var | content_evidence | 0 / 0 | İki etiket de yok | Belgelenmiş destek veya sağlayıcıya özgü normal davranış |
| `open_redirect` | group-B | Var | header_evidence | 1 / 1 | İki etiket var; çalıştırma ölçülmedi | Gövdedeki çıplak URL, aynı site veya normal dönüş adresi |
| `parser_differential` | group-D | Var | content_evidence | 0 / 0 | İki etiket de yok | Farklı hata şablonları, nonce veya CDN |
| `pdf_injection` | group-B | Var | content_evidence | 0 / 0 | İki etiket de yok | Dokümanda zararsız statik dize |
| `php2shell` | group-D | Var | content_evidence | 0 / 0 | İki etiket de yok | Ürün/sürüm veya genel PHP hatası |
| `prototype_pollution` | group-D | Var | differential_replay, dom_execution | 0 / 0 | İki etiket de yok | Eko edilen alan veya geçici yerel kopya |
| `proxy_path_confusion` | group-B | Var | content_evidence | 0 / 0 | İki etiket de yok | Normal rewriter, kamusal içerik veya giriş kabuğu |
| `race_condition` | group-D | Var | state_mutation | 0 / 1 | Pozitif etiket yok | Normal tekrar denemesi, asenkron iş kuyruğu |
| `race_condition_sync` | group-B | Var | state_mutation | 0 / 0 | İki etiket de yok | Geçici gecikme veya kopya süreç kaydı |
| `rate_limit` | group-C | Var | differential_replay, policy_violation | 1 / 1 | İki etiket var; çalıştırma ölçülmedi | Yanlış pencere, ortam throttling veya ortak sayaç |
| `react_rsc_rce` | group-B | Var | runtime_trace, differential_replay | 0 / 0 | İki etiket de yok | Framework parmak izi veya genel bileşen hatası |
| `route_auth_bypass` | group-D | Var | differential_replay | 0 / 0 | İki etiket de yok | Halka açık proxy rotası veya normal login kabuğu |
| `saas_exposure` | group-B | Var | content_evidence | 0 / 0 | İki etiket de yok | Kamusal yardım/tenant sayfası |
| `script_source` | group-D | Var | content_evidence | 0 / 0 | İki etiket de yok | Bilerek açık dağıtım, minified vendor JS |
| `second_order` | group-B | Var | stored_execution | 0 / 0 | İki etiket de yok | Yayımlanan zararsız metin veya inert DOM |
| `secret_exposure` | group-D | Var | content_evidence | 1 / 1 | İki etiket var; çalıştırma ölçülmedi | Örnek anahtar, fixture, vendor sabiti veya rastgele dize |
| `security_headers` | group-D | Var | configuration_evidence | 0 / 0 | İki etiket de yok | Başlığın uygulanmadığı içerik türü veya endpoint |
| `sensitive_data` | group-D | Var | content_evidence | 0 / 1 | Pozitif etiket yok | Örnek kişisel veri, kamusal içerik veya fixture |
| `sensitive_file_discovery` | group-B | Var | content_evidence | 0 / 0 | İki etiket de yok | Soft-404, SPA fallback ya da wildcard rota |
| `server_side_js_injection` | group-B | Var | differential_replay, content_evidence, timing, oast_callback, runtime_trace | 0 / 0 | İki etiket de yok | Sabit dize, dinamik sayfa ya da ağ yavaşlığı |
| `session_lifecycle` | group-D | Var | request_policy | 0 / 0 | İki etiket de yok | Cache’den yanıt veya yenilenen oturum |
| `smuggling` | group-D | Var | protocol_desync | 0 / 0 | İki etiket de yok | TCP kapanması, proxy hatası veya rate-limit |
| `source_code_disclosure` | group-D | Var | content_evidence | 0 / 0 | İki etiket de yok | Doküman örneği ya da kasıtlı açık kaynak |
| `spring_cloud_jolokia` | group-B | Var | content_evidence | 0 / 0 | İki etiket de yok | Mock JSON ya da sadece hizmet/sağlık bilgi izi |
| `sqli` | core-list | Kayıtta yok | differential_replay, boolean_pair, arithmetic_oracle, timing, oast_callback, runtime_trace | 1 / 17 | İki etiket var; çalıştırma ölçülmedi | Eski hata, 400/422, WAF, doğal gecikme |
| `ssrf` | group-B | Var | differential_replay, oast_callback, runtime_trace | 2 / 17 | İki etiket var; çalıştırma ölçülmedi | Yansıtılan URL, proxy hata sayfası, ilişkisiz olay |
| `ssti` | core-list, group-A | Var | differential_replay, timing, oast_callback, runtime_trace | 0 / 0 | İki etiket de yok | İstemci yansıması, örnek çıktı, ortak hata |
| `swagger_exposure` | group-B | Var | content_evidence | 0 / 0 | İki etiket de yok | Herkese açık ürün dokümantasyonu |
| `tenant_isolation` | group-D | Var | identity_boundary, state_mutation | 0 / 0 | İki etiket de yok | Ortak nesne veya rol kaynaklı izin |
| `tls_misconfig` | group-D | Var | configuration_evidence | 0 / 0 | İki etiket de yok | Geliştirme PKI, sanal host/CDN farkı |
| `vulnerable_components` | group-D | Var | content_evidence | 0 / 0 | İki etiket de yok | Backport, minified bundle etiketi, eski ad |
| `webhook_security` | group-D | Var | state_mutation | 0 / 0 | İki etiket de yok | İşleme alınmayan 2xx veya idempotent akış |
| `websocket` | group-D | Var | differential_replay | 0 / 0 | İki etiket de yok | Başarılı el sıkışma, kamusal kanal veya normal kapanma |
| `wordpress_fuzz` | group-C | Var | content_evidence | 0 / 0 | İki etiket de yok | Catch-all, blog fallback veya örnek rota adı |
| `ws_cswsh` | group-B | Var | cross_origin_read, configuration_evidence | 0 / 0 | İki etiket de yok | İşlevsiz oturum, anonim el sıkışma |
| `xpath` | group-D | Var | differential_replay | 0 / 0 | İki etiket de yok | Uygulamanın genel XML hata sayfası |
| `xss` | core-list | Kayıtta yok | dom_execution, differential_replay | 1 / 18 | İki etiket var; çalıştırma ölçülmedi | Atıl şablon, JSON veri bloğu, HTML yorumunda/metinde işaret |
| `xxe` | group-B | Var | differential_replay, oast_callback, runtime_trace | 1 / 1 | İki etiket var; çalıştırma ölçülmedi | Genel ayrıştırma hatası ya da yansıyan XML |

## Öncelikli takip

1. **Ölçüm sözleşmesini düzelt:** CI'da sahte sonuç kayıtlarıyla eksik/tekrarlı kimlik, atlanan yetenek, eksik özet ve boş payda kontrollerini kilitle. Aynı girdide oranları iki farklı toplama fonksiyonuyla hesaplamak yerine amaçlarına göre açıkça ayır.
2. **Tamamlanmayı bulgudan ayır:** Hedefte sonuçsuz kontrol varken geçerli bulguyu koru, fakat kapsama ayrı bir alan ve gerekçe ver. Karma engellenmiş durumları ve devamdan dönüşü sahte durum kayıtlarıyla doğrula.
3. **Modül başına “ölçüldü” iddiasını sınırlı tut:** 13 modülde iki etiketin varlığı yalnızca ölçüm taslağı; 4 modülde sadece negatif etiket, 75 modülde hiç etiket yok. Bağımsız olarak etiketlenmiş kayıtlar olmadan modülün açığı kaçırmadığını söyleme.

[Bu denetimin test komutu](../verification/module-logic-audit/offline.command.txt) · [Çevrimdışı çıktı](../verification/module-logic-audit/offline.stdout.log) · [Makine okunabilir modül envanteri](../verification/module-logic-audit/inventory.json)

