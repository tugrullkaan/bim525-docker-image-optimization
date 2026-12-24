# Docker İmajlarında Çok Aşamalı Derleme ve Taban İmajı Seçiminin Boyut ve Güvenlik Bulguları Üzerindeki Etkisi

**BIM 525 · Bulut Bilişim Mimarisi · Mehmet Tuğrul Kaan**

Bu deney, aynı Go HTTP servisinin dört imajında yerel imaj boyutunu ve Trivy ile Grype’ın raporladığı güvenlik bulgularını karşılaştırır. U1 ve U2 derleme yönteminin etkisini gösterir. U2, A2 ve D2 ise aynı statik uygulamayı farklı çalışma tabanlarında çalıştırır.

| İmaj | Çalışma tabanı | Derleme | MiB | Trivy | Grype |
|---|---|---|---:|---:|---:|
| [U1](docker/Dockerfile.u1) | Ubuntu 24.04 | Tek aşamalı | 577,72 | 264 | 237 |
| [U2](docker/Dockerfile.u2) | Ubuntu 24.04 | Çok aşamalı | 124,45 | 97 | 111 |
| [A2](docker/Dockerfile.a2) | Alpine 3.21.10 | Çok aşamalı | 23,97 | 9 | 8 |
| [D2](docker/Dockerfile.d2) | Distroless Static Debian 12 | Çok aşamalı | 18,33 | 9 | 1 |

Dört imajda da [Go servisi](main.go) `GET /health` isteğine HTTP 200 ve `ok` yanıtını verdi. Dört çalıştırılabilir dosyanın SHA-256 özetleri eşleşti. [Ölçüm kayıtları](measurements/) ilk deneydeki komutları ve imaj kimliklerini içerir. Aşağıdaki komutlar bu deponun dizin yapısına göre düzenlenmiştir.

## Üç araştırma sorusunun sonuçları

1. **Derleme yöntemi (U1 → U2).** Ubuntu 24.04 sabitken çok aşamalı derleme yerel boyutu %78,46 azalttı. Ham bulgu sayısı Trivy’de %63,26, Grype’ta %53,16 düştü. Derleyicinin, kaynak kodun ve önbelleğin ayrı ayrı katkısı ölçülmedi.
2. **Çalışma tabanı (U2, A2, D2).** D2, U2’den %85,27 daha küçüktü. A2 ve D2 için Trivy dokuzar kayıt bildirdi. A2’de yedi yüksek ve iki orta düzey bulgu, D2’de dört yüksek, bir orta ve önem derecesi bilinmeyen dört bulgu vardı. Grype’ın tek kritik bulgusu A2’deydi. Daha küçük boyut tek başına daha düşük risk göstermez.
3. **Tarayıcıların tutarlılığı.** CVE kümelerinde en yüksek Jaccard benzerliği U1’de (%90,91), ortak CVE’lerde en yüksek önem derecesi uyumu U2’de (%98,18) görüldü. A2’de 9 ve 8 ham bulguya karşılık yalnızca 3 ortak CVE vardı.

## Ölçümler

![Yerel imaj boyutu, MiB](figures/imaj-boyutlari.png)

![Trivy ve Grype bulgularının önem derecelerine dağılımı](figures/tarama-bulgulari.png)

[Vektörel boyut grafiği](figures/imaj-boyutlari.pdf) · [Vektörel tarama grafiği](figures/tarama-bulgulari.pdf) · [Sekiz ham JSON raporu](reports/) · [Benzersiz kimlikler ve önem dereceleri](reports/karsilastirma.txt)

22 Aralık 2026 taramalarında Trivy 0.77.0 ve Grype 0.124.0 kullanıldı. Toplamlar Trivy için `Results[].Vulnerabilities[]`, Grype için `matches[]` kayıtlarını sayar. Bir açık farklı paketlerde veya dosyalarda tekrar edebilir. İki aracın önem dereceleri farklılaşabilir. Örneğin A2’deki zlib bulgusu CVE-2026-4738 için Trivy Medium, Grype Critical bildirdi. İki araç da Alpine 3.21.10 için destek sonu nedeniyle tespitlerin eksik kalabileceği uyarısını verdi.

## Trivy ve Grype ne ölçüde aynı sonuçları verdi?

Jaccard benzerliği, iki aracın ortak bildirdiği benzersiz CVE sayısının birleşimdeki benzersiz CVE sayısına oranıdır. Önem uyumu ise yalnızca ortak CVE’lerde, iki aracın aynı önem etiketlerini verdiği kayıtların oranıdır.

| İmaj | Ortak / Birleşim | Jaccard | Aynı önem / Ortak | Önem uyumu |
|---|---:|---:|---:|---:|
| U1 | 90/99 | %90,91 | 87/90 | %96,67 |
| U2 | 55/68 | %80,88 | 54/55 | %98,18 |
| A2 | 3/8 | %37,50 | 1/3 | %33,33 |
| D2 | 1/5 | %20,00 | 0/1 | %0,00 |

| CVE kümelerinin benzerliği | Ortak CVE’lerde önem uyumu |
|:---:|:---:|
| ![Jaccard benzerliği](figures/jaccard.png) | ![Önem derecesi uyumu](figures/onem-uyumu.png) |
| [Vektörel PDF](figures/jaccard.pdf) | [Vektörel PDF](figures/onem-uyumu.pdf) |

[jaccard.py](jaccard.py) aynı CVE’nin paket ve dosya tekrarlarını tekilleştirir. Grype’ın GO kimliği için `relatedVulnerabilities` alanında yalnızca bir farklı CVE varsa o kimliği kullanır. Bu nedenle sonuçlar, ölçüm betiğinin yalnızca birincil kimliklerden hesapladığı `unique_cves` değerlerinden farklı olabilir.

D2’de Grype’ın `GO-2026-7052` kaydı Trivy’nin `CVE-2026-97047` kaydıyla eşleşti. Bu tek ortak bulguya Trivy Medium, Grype High verdi. Dört Debian DLA duyurusu CVE hesabının dışında kaldı. A2 ve D2’de ortak CVE sayıları düşük olduğundan tek bir kayıt bile oranı büyük ölçüde değiştirir.

### Kimlik eşleştirme kuralının etkisi (Tablo IX)

| İmaj | Ham kimlikler | GO eşleştirmesi sonrası tüm kimlikler | Yalnız CVE |
|---|---:|---:|---:|
| U1 | %86,54 | %90,91 | %90,91 |
| U2 | %78,26 | %80,88 | %80,88 |
| A2 | %22,22 | %37,50 | %37,50 |
| D2 | %0,00 | %11,11 | %20,00 |

D2’de ham kimliklerin kesişimi boştu (0/10). GO eşleştirmesiyle oran 1/9 oldu. Dört DLA kaydı dışarıda bırakılınca aynı ortak CVE için oran 1/5’e çıktı. Üç hesapta da aynı raporlar kullanıldı. Ana karşılaştırma ve Jaccard grafiği son sütuna dayanır.

[Ayrıntılı karşılaştırma raporunu](reports/BIM525-Jaccard.html) indirip tarayıcıda açın. Aynı raporu Python 3.10 veya üstüyle depo kökünde yeniden oluşturmak için aşağıdaki komutu kullanın.

```bash
python jaccard.py reports karsilastirma.html
```

Yeni taramalar için ilk argüman olarak sekiz JSON dosyasının bulunduğu çalışma klasörünü verin.

## 22 Aralık 2026 tarihli tekrar ölçümü

[Özet tablo](measurements/repeat-20261222T213139784067Z/summary.csv) · [Sekiz ham günlük](measurements/repeat-20261222T213139784067Z/)

[U1](measurements/U1-olcum.txt) ve [U2](measurements/U2-olcum.txt) derleme kayıtları 22 Kasım 2026 tarihlidir. İmaj kimlikleri [dört imajın doğrulama kaydında](measurements/D2-olcum.txt) ve TAR ölçümlerinde karşılaştırılabilir. Güvenlik taramalarının tekrarı 22 Aralık 2026 saat 21:31:39 UTC’de başladı. Trivy veritabanının güncelleme saati 13:16:59, Grype veritabanının oluşturulma saati 06:20:55 UTC idi. [İlk ölçümün JSON raporları](reports/) korunmuştur. Dört imaj ve iki araç için CSV’deki sekiz satırın bulgu sayıları, önem dağılımları ve benzersiz birincil kimlik sayıları her iki ölçümün raporlarıyla eşleşmektedir.

| İmaj | Trivy günlüğü | Grype günlüğü |
|---|---|---|
| U1 | [trivy-u1.log](measurements/repeat-20261222T213139784067Z/trivy-u1.log) | [grype-u1.log](measurements/repeat-20261222T213139784067Z/grype-u1.log) |
| U2 | [trivy-u2.log](measurements/repeat-20261222T213139784067Z/trivy-u2.log) | [grype-u2.log](measurements/repeat-20261222T213139784067Z/grype-u2.log) |
| A2 | [trivy-a2.log](measurements/repeat-20261222T213139784067Z/trivy-a2.log) | [grype-a2.log](measurements/repeat-20261222T213139784067Z/grype-a2.log) |
| D2 | [trivy-d2.log](measurements/repeat-20261222T213139784067Z/trivy-d2.log) | [grype-d2.log](measurements/repeat-20261222T213139784067Z/grype-d2.log) |

Grype’ın U1, U2 ve D2 günlükleri sıfır bayttır. Bu üç dosya özgün hâliyle saklandı. Boş günlük, sıfır bulgu anlamına gelmez. A2 günlüklerinde her iki araç da Alpine sürümünün destek süresinin sona erdiğini bildirir.

CSV’deki `unique_cves` yalnızca birincil CVE kimliklerini sayar. Jaccard hesabında tek bir CVE’ye karşılık gelen GO kimlikleri de eşleştirilir. Örneğin D2 için Grype satırında bir bulgu ve sıfır birincil CVE vardır. Eşleştirme sonrasında bir ortak CVE elde edilir.

### Yerel imaj ve TAR arşiv boyutları

[Tablo VI için ölçüm verileri](measurements/repeat-20261222T213139784067Z/TAR-olcumleri.csv) · [Tekrar ölçümünün özeti](measurements/repeat-20261222T213139784067Z/summary.csv)

| İmaj | Yerel boyut (MiB) | TAR (bayt) | TAR (MiB) | Gzip katmanı |
|---|---:|---:|---:|---:|
| U1 | 577,72 | 126.561.280 | 120,70 | 5 |
| U2 | 124,45 | 34.472.960 | 32,88 | 3 |
| A2 | 23,97 | 8.304.128 | 7,92 | 3 |
| D2 | 18,33 | 5.407.744 | 5,16 | 14 |

Yerel boyut Docker’ın `Size` alanından, TAR boyutu 22 Aralık 2026 tekrarında `docker save` ile oluşturulan dosyanın bayt uzunluğundan alınmıştır. MiB değerleri için her iki sayı da 1.048.576’ya bölünmüştür. A2’den D2’ye geçişte yerel boyut %23,52, TAR boyutu %34,88 azalmıştır. Bu oranlar ağ trafiğini, başlatma süresini veya fatura tutarını ölçmez.

CSV’deki `archive_sha256` arşivin tamamına, `config_id` imaj yapılandırmasına, `image_id` Docker’daki imaja aittir. Gzip katman sayısı, arşivdeki `manifest.json` kaydının katman listesinden alınmıştır. Katmanların açılmış içerikleri çalıştırma kaydındaki özetlerle karşılaştırılmıştır. Ham TAR dosyaları yerel ortamda tutulur. Yeni dışa aktarımların dosya özeti ve boyutu değişebilir.

### Boyut ve ham bulgu sayılarındaki azalma (Tablo VII)

| Geçiş | Yerel | TAR | Trivy | Grype |
|---|---:|---:|---:|---:|
| U1 → U2 | %78,46 | %72,76 | %63,26 | %53,16 |
| U2 → A2 | %80,74 | %75,91 | %90,72 | %92,79 |
| U2 → D2 | %85,27 | %84,31 | %90,72 | %99,10 |
| A2 → D2 | %23,52 | %34,88 | %0,00 | %87,50 |
| U1 → D2 | %96,83 | %95,73 | %96,59 | %99,58 |

Her sütunda azalma `100 × (ilk − son) / ilk` ile hesaplandı. Boyutlarda yuvarlanmamış bayt değerleri kullanıldı. U1 → D2 geçişinde hem derleme yöntemi hem çalışma tabanı değişti.

## Kapsam ve sınırlılıklar

- Deney tek Go servisiyle `linux/amd64` üzerinde yapıldı. Tek ve çok aşamalı derleme yalnız Ubuntu’da karşılaştırıldı.
- İki tarayıcı aynı statik TAR arşivini inceledi. Çalışma sırasında eklenen paketler, açıkların fiilî riski ve tarayıcıların tespit doğruluğu test edilmedi. Veritabanı güncellemeleri aynı imajın sonuçlarını değiştirebilir.
- D2’de %0 önem uyumu tek ortak CVE’ye dayanır. Bu oran tüm Distroless imajlarına genellenemez.
- Depolama ve aktarım ücretleri, indirme ve uygulamanın hazır olma süreleri ölçülmedi. Önbellekteki katmanlar tekrar kullanılabildiği için TAR boyutu doğrudan ağ trafiğini göstermez.

## Deneyi tekrarlama

Docker BuildKit ve Linux konteynerleri etkin olmalıdır. Bash komutlarını depo kökünde çalıştırın. Hedef `linux/amd64`, Go sürümü 1.26.11 ve derleme ayarı `CGO_ENABLED=0` olarak seçildi. Dockerfile’ların varsayılan Go sürümü 1.26.0 olduğundan deney sürümünü elde etmek için aşağıdaki `--build-arg GO_VERSION=1.26.11` seçeneğini koruyun. U1’in özgün Dockerfile’ında Ubuntu etiketi kullanıldığı için aşağıda derleme sırasında aynı digest sabitlenir.

```bash
set -e
ubuntu=ubuntu:24.04@sha256:9c7f200c07e3d4a03e7249d2c16bf66a51120fb876aa2242cf31451412543289
alpine=alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
opts=(--platform linux/amd64 --build-arg GO_VERSION=1.26.11)
sed "1s|ubuntu:24.04|$ubuntu|" docker/Dockerfile.u1 | docker build "${opts[@]}" -f - -t go-app:u1 .
docker build "${opts[@]}" --build-arg BASE_IMAGE="$ubuntu" -f docker/Dockerfile.u2 -t go-app:u2 .
docker build "${opts[@]}" --build-arg BUILDER_IMAGE="$ubuntu" --build-arg RUNTIME_IMAGE="$alpine" -f docker/Dockerfile.a2 -t go-app:a2 .
docker build "${opts[@]}" --build-arg BUILDER_IMAGE="$ubuntu" -f docker/Dockerfile.d2 -t go-app:d2 .
```

Özel bir kök sertifika paketi gerekiyorsa derleme öncesinde `opts` dizisine `--secret id=download_ca,src=/path/to/ca.pem` ekleyin. D2’nin çalışma tabanı Dockerfile içinde digest ile sabitlenmiştir. APT paketlerinin ve güvenlik veritabanlarının zamanla güncellenmesi sonuçları değiştirebilir.

### Boyut ve işlev kontrolü

```bash
mkdir -p rerun
for tag in u1 u2 a2 d2; do
  image="go-app:$tag"
  docker image inspect --format '{{.RepoTags}} {{.Size}}' "$image"
  cid=$(docker run -d --rm -p 127.0.0.1::8080 "$image")
  trap 'docker stop "$cid" >/dev/null' EXIT
  addr=$(docker port "$cid" 8080/tcp)
  curl -fsS --retry 5 --retry-connrefused "http://$addr/"
  curl -fsSi --retry 5 --retry-connrefused "http://$addr/health"
  docker cp "$cid:/app/server" "rerun/$tag-server"
  sha256sum "rerun/$tag-server"
  docker stop "$cid" >/dev/null
  trap - EXIT
done
```

Yerel boyutu MiB cinsine çevirmek için bayt değerini 1.048.576’ya bölün.

### Dört imajı tek komutla ölçme

[measure.py](measure.py) Python 3.10+ ve Linux konteynerleri çalıştırabilen Docker gerektirir. Önce yukarıdaki dört imajı oluşturun. Depo kökünde çalıştırın.

```bash
python measure.py
```

İlk çalıştırma, digest ile sabitlenmiş tarayıcıları ve arşiv kopyalama yardımcısını indirir. Trivy ve Grype kendi veritabanlarını birer kez günceller. Veritabanları için birkaç GB boş alan gerekir. Aynı veritabanlarını kullanarak tekrarlamak için aşağıdaki komutu çalıştırın.

```bash
python measure.py --offline
```

Varsayılan Docker birimleri `bim525-trivy-cache` ve `bim525-grype-cache` olarak adlandırılır. Hazır önbellekler için `--trivy-cache` ve `--grype-cache` seçeneklerine birim adı veya mutlak dizin yolu verilebilir. Aynı önbellekleri kullanan iki ölçümü eşzamanlı başlatmayın. Çevrimdışı çalıştırmada tarayıcıların veritabanı geçerlilik kuralları uygulanır.

#### Ölçüm kontrolleri

1. **Boyut.** `docker image inspect` ile alınan `.Size` bayt cinsindendir. MB için 1.000.000, MiB için 1.048.576 kullanılır. Her imajın son katman geçmişi `*-layers.jsonl` dosyasında tutulur. Çok aşamalı bir imajın geçmişi yalnız son aşamaya taşınan katmanları gösterir.
2. **Tarama girdisi.** Her etiket bir kez `docker save` ile dışa aktarılır. Geçici Docker birimindeki kopyanın SHA-256 özeti kontrol edilir. İki tarayıcı aynı salt okunur arşivi ağ erişimi kapalı olarak okur. Her iki rapordaki imaj yapılandırma kimlikleri eşleşmelidir.
3. **Sayım.** `findings` ham kayıt sayısıdır. `unique_ids` aynı rapordaki farklı birincil kimlikleri, `unique_cves` ise birincil kimliği CVE biçiminde olan farklı kayıt kimliklerini sayar. GO ve GHSA kayıtlarının diğer adları CVE’ye çevrilmez. Önem sütunları ham kayıt sayılarıdır. Trivy için Negligible sütunundaki 0, bu kategorinin kullanılmadığını gösterir.
4. **Zaman ve sürüm.** Dört imaj aynı UTC gününde taranır. Her araç için veritabanı bilgileri çalışma boyunca karşılaştırılır. Tarih veya veritabanı değişirse ölçüm durur. Yeni veritabanlarıyla elde edilen sayılar 22 Aralık 2026 kayıtlarından farklı olabilir.

Her çalıştırma `rerun/<UTC-zamanı>/` altında dört TAR, dört katman dökümü, sekiz JSON raporu ve sekiz tarayıcı günlüğü üretir. `run.json` zaman damgalarını, sürümleri, imaj kimliklerini ve arşiv özetlerini içerir. Başarıyla tamamlanan çalışmanın son çıktısı sekiz satırlık `summary.csv` dosyasıdır. Hata durumunda ilgili `.log` dosyasını inceleyin. Yeni ölçümler Git dışında tutulur.
