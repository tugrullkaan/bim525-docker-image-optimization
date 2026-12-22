# Docker imaj optimizasyonu ve güvenlik taramaları

**BIM 525 · Bulut Bilişim Mimarisi · Mehmet Tuğrul Kaan**

Bu deney, aynı Go HTTP servisinin dört imajında yerel imaj boyutunu ve Trivy ile Grype’ın raporladığı güvenlik bulgularını karşılaştırır. U1 ve U2 derleme yönteminin etkisini gösterir. U2, A2 ve D2 ise aynı statik uygulamayı farklı çalışma tabanlarında çalıştırır.

| İmaj | Çalışma tabanı | Derleme | MiB | Trivy | Grype |
|---|---|---|---:|---:|---:|
| [U1](docker/Dockerfile.u1) | Ubuntu 24.04 | Tek aşamalı | 577,72 | 264 | 237 |
| [U2](docker/Dockerfile.u2) | Ubuntu 24.04 | Çok aşamalı | 124,45 | 97 | 111 |
| [A2](docker/Dockerfile.a2) | Alpine 3.21.10 | Çok aşamalı | 23,97 | 9 | 8 |
| [D2](docker/Dockerfile.d2) | Distroless Static Debian 12 | Çok aşamalı | 18,33 | 9 | 1 |

Dört imajda da [Go servisi](main.go) `GET /health` isteğine HTTP 200 ve `ok` yanıtını verdi. Dört çalıştırılabilir dosyanın SHA-256 özetleri eşleşti. [Ölçüm kayıtları](measurements/) ilk deneydeki komutları ve imaj kimliklerini içerir. Aşağıdaki komutlar bu deponun dizin yapısına göre düzenlenmiştir.

## Ölçümler

![Yerel imaj boyutu, MiB](figures/imaj-boyutlari.png)

![Trivy ve Grype bulgularının önem derecelerine dağılımı](figures/tarama-bulgulari.png)

[Vektörel boyut grafiği](figures/imaj-boyutlari.pdf) · [Vektörel tarama grafiği](figures/tarama-bulgulari.pdf) · [Sekiz ham JSON raporu](reports/) · [Benzersiz kimlikler ve önem dereceleri](reports/karsilastirma.txt)

22 Aralık 2026 taramalarında Trivy 0.77.0 ve Grype 0.124.0 kullanıldı. Toplamlar Trivy için `Results[].Vulnerabilities[]`, Grype için `matches[]` kayıtlarını sayar. Bir açık farklı paketlerde veya dosyalarda tekrar edebilir. İki aracın önem dereceleri farklılaşabilir. Örneğin A2’deki zlib bulgusu CVE-2026-4738 için Trivy Medium, Grype Critical bildirdi. İki araç da Alpine 3.21.10 için destek sonu nedeniyle tespitlerin eksik kalabileceği uyarısını verdi.

## Deneyi tekrarlama

Docker BuildKit ve Linux konteynerleri etkin olmalıdır. Bash komutlarını depo kökünde çalıştırın. Hedef `linux/amd64`, Go sürümü 1.26.11 ve derleme ayarı `CGO_ENABLED=0` olarak seçildi. U1’in özgün Dockerfile’ında Ubuntu etiketi kullanıldığı için aşağıda derleme sırasında aynı digest sabitlenir.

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
  curl -fsSi --retry 5 --retry-connrefused "http://$addr/health"
  docker cp "$cid:/app/server" "rerun/$tag-server"
  sha256sum "rerun/$tag-server"
  docker stop "$cid" >/dev/null
  trap - EXIT
done
```

Yerel boyutu MiB cinsine çevirmek için bayt değerini 1.048.576’ya bölün.

### Tarama

Trivy ve Grype komut satırı araçlarını kurun. Her aracın veritabanını bir kez güncelleyin. Yeni raporlar `rerun/` altına yazılır.

```bash
mkdir -p rerun
trivy image --download-db-only
grype db update
for tag in u1 u2 a2 d2; do
  docker save -o "rerun/$tag.tar" "go-app:$tag"
  trivy image --input "rerun/$tag.tar" --skip-db-update --offline-scan --scanners vuln --format json --output "rerun/trivy-$tag.json"
  GRYPE_DB_AUTO_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false grype "docker-archive:rerun/$tag.tar" -o json --file "rerun/grype-$tag.json"
done
```
